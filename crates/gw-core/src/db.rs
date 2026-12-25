//! SQLite database setup, idempotent migrations, and `SqliteOAuthStore`
//! matching `src/db/client.ts`, `src/db/migrations.ts`, and `src/oauth-store.ts`.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("database lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedAccessTokenRecord {
    #[serde(rename = "clientId")]
    pub client_id: String,
    pub scopes: Vec<String>,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedRefreshTokenRecord {
    #[serde(rename = "clientId")]
    pub client_id: String,
    pub scopes: Vec<String>,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthStoreCounts {
    pub clients: i64,
    pub access_tokens: i64,
    pub refresh_tokens: i64,
}

#[derive(Debug, Clone)]
pub struct PersistedTokenPair {
    pub access_token_hash: String,
    pub access_token: PersistedAccessTokenRecord,
    pub refresh_token_hash: String,
    pub refresh_token: PersistedRefreshTokenRecord,
}

/// Dynamic Client Registration (RFC 7591) input payload.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientRegistrationRequest {
    pub redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
}

/// Persisted OAuth 2.1 client metadata (RFC 7591).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthClientInformation {
    pub client_id: String,
    pub client_id_issued_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    pub redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
}

/// Returns `<state_dir>/gemini-workspace.sqlite`.
pub fn database_path(state_dir: &Path) -> PathBuf {
    state_dir.join("gemini-workspace.sqlite")
}

/// Check whether a redirect URI's hostname is permitted.
/// Always allows loopback (`localhost`, `127.0.0.1`, `[::1]`) or any host in `allowed_hosts`.
pub fn redirect_host_allowed(redirect_uri: &str, allowed_hosts: &[String]) -> bool {
    let parsed = match Url::parse(redirect_uri) {
        Ok(u) => u,
        Err(_) => return false,
    };
    let host = match parsed.host_str() {
        Some(h) => h,
        None => return false,
    };
    if matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") {
        return true;
    }
    allowed_hosts.iter().any(|allowed| allowed == host)
}

/// Open (or create) the SQLite database under `state_dir`, set permissions and PRAGMAs,
/// and apply idempotent OAuth/activity migrations.
pub fn open_database(state_dir: &Path) -> Result<Connection, DbError> {
    fs::create_dir_all(state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
    }

    let path = database_path(state_dir);
    let mut conn = Connection::open(&path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }

    configure_pragmas(&conn)?;
    migrate_database(&mut conn)?;
    Ok(conn)
}

fn configure_pragmas(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA foreign_keys = ON;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -16384;
        PRAGMA mmap_size = 67108864;
        ",
    )?;
    Ok(())
}

/// Idempotent OAuth + activity schema setup matching `src/db/migrations.ts`.
pub fn migrate_database(conn: &mut Connection) -> Result<(), DbError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS devspace_schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS oauth_clients (
          client_id TEXT PRIMARY KEY,
          client_json TEXT NOT NULL,
          issued_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS oauth_clients_issued_at_idx
          ON oauth_clients(issued_at DESC);

        CREATE TABLE IF NOT EXISTS oauth_access_tokens (
          token_hash TEXT PRIMARY KEY,
          client_id TEXT NOT NULL,
          scopes_json TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          resource TEXT,
          FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS oauth_access_tokens_client_id_idx
          ON oauth_access_tokens(client_id);

        CREATE INDEX IF NOT EXISTS oauth_access_tokens_expires_at_idx
          ON oauth_access_tokens(expires_at);

        CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
          token_hash TEXT PRIMARY KEY,
          client_id TEXT NOT NULL,
          scopes_json TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          resource TEXT,
          FOREIGN KEY (client_id) REFERENCES oauth_clients(client_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_client_id_idx
          ON oauth_refresh_tokens(client_id);

        CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_expires_at_idx
          ON oauth_refresh_tokens(expires_at);

        CREATE TABLE IF NOT EXISTS mcp_activity_calls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          created_at TEXT NOT NULL,
          mcp_session_id TEXT NOT NULL,
          tool TEXT NOT NULL,
          args_json TEXT NOT NULL,
          output_preview TEXT NOT NULL,
          duration_ms INTEGER NOT NULL,
          is_error INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS mcp_activity_calls_session_idx
          ON mcp_activity_calls(mcp_session_id, id DESC);
        ",
    )?;

    let has_oauth_migration: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM devspace_schema_migrations WHERE version = 2",
            [],
            |row| row.get(0),
        )
        .optional()?;

    if has_oauth_migration.is_none() {
        let applied_at = format_unix_iso_utc(now_unix_secs());
        tx.execute(
            "INSERT INTO devspace_schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![2i64, "oauth-state", applied_at],
        )?;
    }

    tx.commit()?;
    Ok(())
}

/// Thread-safe SQLite store for OAuth 2.1 clients, SHA-256 hashed access tokens,
/// and SHA-256 hashed refresh tokens with rotation grace window.
pub struct SqliteOAuthStore {
    conn: Mutex<Connection>,
    refresh_token_grace_seconds: u64,
}

impl SqliteOAuthStore {
    /// Open a persistent SQLite OAuth store in `state_dir`.
    pub fn open(state_dir: &Path, refresh_token_grace_seconds: u64) -> Result<Self, DbError> {
        let conn = open_database(state_dir)?;
        let store = Self {
            conn: Mutex::new(conn),
            refresh_token_grace_seconds,
        };
        store.delete_expired_tokens(now_unix_secs())?;
        Ok(store)
    }

    /// Open an in-memory SQLite OAuth store (useful for unit tests).
    pub fn open_in_memory(refresh_token_grace_seconds: u64) -> Result<Self, DbError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        migrate_database(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            refresh_token_grace_seconds,
        })
    }

    pub fn refresh_token_grace_seconds(&self) -> u64 {
        self.refresh_token_grace_seconds
    }

    /// Return current row counts for OAuth clients, access tokens, and refresh tokens.
    pub fn counts(&self) -> Result<OAuthStoreCounts, DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let clients: i64 =
            conn.query_row("SELECT COUNT(*) FROM oauth_clients", [], |r| r.get(0))?;
        let access_tokens: i64 =
            conn.query_row("SELECT COUNT(*) FROM oauth_access_tokens", [], |r| r.get(0))?;
        let refresh_tokens: i64 =
            conn.query_row("SELECT COUNT(*) FROM oauth_refresh_tokens", [], |r| r.get(0))?;
        Ok(OAuthStoreCounts {
            clients,
            access_tokens,
            refresh_tokens,
        })
    }

    pub fn get_client(&self, client_id: &str) -> Result<Option<OAuthClientInformation>, DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt =
            conn.prepare_cached("SELECT client_json FROM oauth_clients WHERE client_id = ?1")?;
        let raw: Option<String> = stmt
            .query_row(params![client_id], |row| row.get(0))
            .optional()?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn register_client(
        &self,
        req: ClientRegistrationRequest,
        allowed_redirect_hosts: &[String],
    ) -> Result<OAuthClientInformation, DbError> {
        if req.redirect_uris.is_empty()
            || !req
                .redirect_uris
                .iter()
                .all(|uri| redirect_host_allowed(uri, allowed_redirect_hosts))
        {
            return Err(DbError::InvalidRequest(
                "Client redirect_uri is not allowed for this Gemini Workspace server".into(),
            ));
        }

        let now = now_unix_secs();
        let auth_method = req
            .token_endpoint_auth_method
            .unwrap_or_else(|| "client_secret_post".to_string());
        let (client_secret, client_secret_expires_at) = if auth_method != "none" {
            let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            (Some(secret), Some(0))
        } else {
            (None, None)
        };
        let registered = OAuthClientInformation {
            client_id: format!("gemini-workspace-{}", Uuid::new_v4()),
            client_id_issued_at: now,
            client_secret,
            client_secret_expires_at,
            redirect_uris: req.redirect_uris,
            client_name: req.client_name,
            token_endpoint_auth_method: auth_method,
            grant_types: req.grant_types.unwrap_or_else(|| {
                vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ]
            }),
            response_types: req
                .response_types
                .unwrap_or_else(|| vec!["code".to_string()]),
            scope: req.scope,
            client_uri: req.client_uri,
            logo_uri: req.logo_uri,
            software_id: req.software_id,
            software_version: req.software_version,
        };

        let json = serde_json::to_string(&registered)?;
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt = conn.prepare_cached(
            "INSERT INTO oauth_clients (client_id, client_json, issued_at) VALUES (?1, ?2, ?3)",
        )?;
        stmt.execute(params![registered.client_id, json, now])?;

        Ok(registered)
    }

    #[cfg(test)]
    pub(crate) fn upsert_client_for_test(
        &self,
        client: &OAuthClientInformation,
    ) -> Result<(), DbError> {
        let json = serde_json::to_string(client)?;
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO oauth_clients (client_id, client_json, issued_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(client_id) DO UPDATE SET client_json = excluded.client_json, issued_at = excluded.issued_at",
            params![client.client_id, json, client.client_id_issued_at],
        )?;
        Ok(())
    }

    pub fn save_access_token(
        &self,
        token_hash: &str,
        record: &PersistedAccessTokenRecord,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        save_access_token_conn(&conn, token_hash, record)
    }

    pub fn get_access_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<PersistedAccessTokenRecord>, DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt = conn.prepare_cached(
            "SELECT client_id, scopes_json, expires_at, resource FROM oauth_access_tokens WHERE token_hash = ?1",
        )?;
        let row: Option<(String, String, i64, Option<String>)> = stmt
            .query_row(params![token_hash], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        match row {
            Some((client_id, scopes_json, expires_at, resource)) => {
                let scopes = parse_scopes_json(&scopes_json)?;
                Ok(Some(PersistedAccessTokenRecord {
                    client_id,
                    scopes,
                    expires_at,
                    resource,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn delete_access_token(&self, token_hash: &str) -> Result<(), DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt =
            conn.prepare_cached("DELETE FROM oauth_access_tokens WHERE token_hash = ?1")?;
        stmt.execute(params![token_hash])?;
        Ok(())
    }

    pub fn save_refresh_token(
        &self,
        token_hash: &str,
        record: &PersistedRefreshTokenRecord,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        save_refresh_token_conn(&conn, token_hash, record)
    }

    pub fn get_refresh_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<PersistedRefreshTokenRecord>, DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt = conn.prepare_cached(
            "SELECT client_id, scopes_json, expires_at, resource FROM oauth_refresh_tokens WHERE token_hash = ?1",
        )?;
        let row: Option<(String, String, i64, Option<String>)> = stmt
            .query_row(params![token_hash], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        match row {
            Some((client_id, scopes_json, expires_at, resource)) => {
                let scopes = parse_scopes_json(&scopes_json)?;
                Ok(Some(PersistedRefreshTokenRecord {
                    client_id,
                    scopes,
                    expires_at,
                    resource,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn delete_refresh_token(&self, token_hash: &str) -> Result<(), DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt =
            conn.prepare_cached("DELETE FROM oauth_refresh_tokens WHERE token_hash = ?1")?;
        stmt.execute(params![token_hash])?;
        Ok(())
    }

    /// Atomically save a new access+refresh token pair, optionally rotating a consumed
    /// refresh token with the configured grace window (`min(expires_at, now + grace)`).
    pub fn save_token_pair(
        &self,
        pair: &PersistedTokenPair,
        consumed_refresh_token_hash: Option<&str>,
    ) -> Result<bool, DbError> {
        self.save_token_pair_at(pair, consumed_refresh_token_hash, now_unix_secs())
    }

    /// Deterministic variant of `save_token_pair` taking an explicit `now_secs` timestamp.
    pub fn save_token_pair_at(
        &self,
        pair: &PersistedTokenPair,
        consumed_refresh_token_hash: Option<&str>,
        now_secs: i64,
    ) -> Result<bool, DbError> {
        let mut conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(consumed_hash) = consumed_refresh_token_hash {
            // Retried rotations must not extend the original grace deadline or TTL.
            let changed = if self.refresh_token_grace_seconds > 0 {
                let grace_deadline = now_secs.saturating_add(self.refresh_token_grace_seconds as i64);
                let mut stmt = tx.prepare_cached(
                    "UPDATE oauth_refresh_tokens SET expires_at = min(expires_at, ?1) WHERE token_hash = ?2 AND expires_at >= ?3",
                )?;
                stmt.execute(params![grace_deadline, consumed_hash, now_secs])?
            } else {
                let mut stmt =
                    tx.prepare_cached("DELETE FROM oauth_refresh_tokens WHERE token_hash = ?1")?;
                stmt.execute(params![consumed_hash])?
            };

            if changed != 1 {
                tx.rollback()?;
                return Ok(false);
            }
        }

        save_access_token_conn(&tx, &pair.access_token_hash, &pair.access_token)?;
        save_refresh_token_conn(&tx, &pair.refresh_token_hash, &pair.refresh_token)?;
        tx.commit()?;
        Ok(true)
    }

    pub fn delete_expired_tokens(&self, now_seconds: i64) -> Result<(), DbError> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt_acc =
            conn.prepare_cached("DELETE FROM oauth_access_tokens WHERE expires_at < ?1")?;
        stmt_acc.execute(params![now_seconds])?;
        let mut stmt_ref =
            conn.prepare_cached("DELETE FROM oauth_refresh_tokens WHERE expires_at < ?1")?;
        stmt_ref.execute(params![now_seconds])?;
        Ok(())
    }

    /// Bounded batched cleanup of expired tokens, safe to invoke off the hot path.
    pub fn delete_expired_tokens_batched(
        &self,
        now_seconds: i64,
        batch_size: usize,
    ) -> Result<usize, DbError> {
        let limit = batch_size.max(1) as i64;
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;
        let mut stmt_acc = conn.prepare_cached(
            "DELETE FROM oauth_access_tokens WHERE rowid IN (SELECT rowid FROM oauth_access_tokens WHERE expires_at < ?1 LIMIT ?2)",
        )?;
        let deleted_acc = stmt_acc.execute(params![now_seconds, limit])?;
        let mut stmt_ref = conn.prepare_cached(
            "DELETE FROM oauth_refresh_tokens WHERE rowid IN (SELECT rowid FROM oauth_refresh_tokens WHERE expires_at < ?1 LIMIT ?2)",
        )?;
        let deleted_ref = stmt_ref.execute(params![now_seconds, limit])?;
        Ok(deleted_acc + deleted_ref)
    }
}

const DEFAULT_SCOPE_JSON: &str = r#"["gemini-workspace"]"#;

#[inline]
fn parse_scopes_json(raw: &str) -> Result<Vec<String>, DbError> {
    if raw == DEFAULT_SCOPE_JSON {
        return Ok(vec!["gemini-workspace".to_string()]);
    }
    Ok(serde_json::from_str(raw)?)
}

#[inline]
fn serialize_scopes_json(scopes: &[String]) -> Result<Cow<'static, str>, DbError> {
    if scopes.len() == 1 && scopes[0] == "gemini-workspace" {
        return Ok(Cow::Borrowed(DEFAULT_SCOPE_JSON));
    }
    Ok(Cow::Owned(serde_json::to_string(scopes)?))
}

fn save_access_token_conn(
    conn: &Connection,
    token_hash: &str,
    record: &PersistedAccessTokenRecord,
) -> Result<(), DbError> {
    let scopes_json = serialize_scopes_json(&record.scopes)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO oauth_access_tokens (token_hash, client_id, scopes_json, expires_at, resource)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(token_hash) DO UPDATE SET
           client_id = excluded.client_id,
           scopes_json = excluded.scopes_json,
           expires_at = excluded.expires_at,
           resource = excluded.resource",
    )?;
    stmt.execute(params![
        token_hash,
        record.client_id,
        scopes_json.as_ref(),
        record.expires_at,
        record.resource,
    ])?;
    Ok(())
}

fn save_refresh_token_conn(
    conn: &Connection,
    token_hash: &str,
    record: &PersistedRefreshTokenRecord,
) -> Result<(), DbError> {
    let scopes_json = serialize_scopes_json(&record.scopes)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO oauth_refresh_tokens (token_hash, client_id, scopes_json, expires_at, resource)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(token_hash) DO UPDATE SET
           client_id = excluded.client_id,
           scopes_json = excluded.scopes_json,
           expires_at = excluded.expires_at,
           resource = excluded.resource",
    )?;
    stmt.execute(params![
        token_hash,
        record.client_id,
        scopes_json.as_ref(),
        record.expires_at,
        record.resource,
    ])?;
    Ok(())
}

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Minimal dependency-free UTC ISO-8601 formatter for `devspace_schema_migrations.applied_at`.
fn format_unix_iso_utc(secs: i64) -> String {
    // Civil-from-days algorithm (Howard Hinnant)
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_allowed_redirect_hosts;
    use tempfile::tempdir;

    #[test]
    fn open_database_is_idempotent_and_migrates() {
        let dir = tempdir().unwrap();
        let store1 = SqliteOAuthStore::open(dir.path(), 300).unwrap();
        drop(store1);
        let store2 = SqliteOAuthStore::open(dir.path(), 300).unwrap();
        assert!(database_path(dir.path()).exists());
        assert_eq!(store2.refresh_token_grace_seconds(), 300);
    }

    #[test]
    fn dcr_validates_redirect_hosts() {
        let store = SqliteOAuthStore::open_in_memory(300).unwrap();
        let allowed = default_allowed_redirect_hosts();

        let ok = store
            .register_client(
                ClientRegistrationRequest {
                    redirect_uris: vec![
                        "https://gemini.google.com/oauth/callback".into(),
                        "http://127.0.0.1:4321/cb".into(),
                    ],
                    client_name: Some("Gemini".into()),
                    ..Default::default()
                },
                &allowed,
            )
            .unwrap();
        assert!(ok.client_id.starts_with("gemini-workspace-"));
        assert_eq!(store.get_client(&ok.client_id).unwrap(), Some(ok));

        let err = store.register_client(
            ClientRegistrationRequest {
                redirect_uris: vec!["https://evil.example.com/cb".into()],
                ..Default::default()
            },
            &allowed,
        );
        assert!(matches!(err, Err(DbError::InvalidRequest(_))));
    }

    #[test]
    fn refresh_token_rotation_enforces_300s_grace_without_extending_deadline() {
        let store = SqliteOAuthStore::open_in_memory(300).unwrap();
        let client = store
            .register_client(
                ClientRegistrationRequest {
                    redirect_uris: vec!["http://localhost:8080/cb".into()],
                    ..Default::default()
                },
                &default_allowed_redirect_hosts(),
            )
            .unwrap();

        let t0: i64 = 1_700_000_000;
        let pair1 = PersistedTokenPair {
            access_token_hash: "acc1".into(),
            access_token: PersistedAccessTokenRecord {
                client_id: client.client_id.clone(),
                scopes: vec!["gemini-workspace".into()],
                expires_at: t0 + 3600,
                resource: Some("http://127.0.0.1:7676/mcp".into()),
            },
            refresh_token_hash: "ref1".into(),
            refresh_token: PersistedRefreshTokenRecord {
                client_id: client.client_id.clone(),
                scopes: vec!["gemini-workspace".into()],
                expires_at: t0 + 2_592_000,
                resource: Some("http://127.0.0.1:7676/mcp".into()),
            },
        };
        assert!(store.save_token_pair_at(&pair1, None, t0).unwrap());

        // Rotate ref1 at t0 + 100 -> ref1's expires_at shrinks to t0 + 100 + 300 = t0 + 400
        let pair2 = PersistedTokenPair {
            access_token_hash: "acc2".into(),
            access_token: pair1.access_token.clone(),
            refresh_token_hash: "ref2".into(),
            refresh_token: pair1.refresh_token.clone(),
        };
        assert!(store
            .save_token_pair_at(&pair2, Some("ref1"), t0 + 100)
            .unwrap());
        let ref1_after = store.get_refresh_token("ref1").unwrap().unwrap();
        assert_eq!(ref1_after.expires_at, t0 + 400);

        // Retry rotating ref1 at t0 + 250 (within grace window) -> deadline stays at t0 + 400
        let pair3 = PersistedTokenPair {
            access_token_hash: "acc3".into(),
            access_token: pair1.access_token.clone(),
            refresh_token_hash: "ref3".into(),
            refresh_token: pair1.refresh_token.clone(),
        };
        assert!(store
            .save_token_pair_at(&pair3, Some("ref1"), t0 + 250)
            .unwrap());
        let ref1_retry = store.get_refresh_token("ref1").unwrap().unwrap();
        assert_eq!(ref1_retry.expires_at, t0 + 400);

        // Attempt rotating ref1 at t0 + 401 (past grace window) -> rejected
        let pair4 = PersistedTokenPair {
            access_token_hash: "acc4".into(),
            access_token: pair1.access_token.clone(),
            refresh_token_hash: "ref4".into(),
            refresh_token: pair1.refresh_token.clone(),
        };
        assert!(!store
            .save_token_pair_at(&pair4, Some("ref1"), t0 + 401)
            .unwrap());
    }
}
