# AGENTS.md — gemini-workspace-rs

## Architecture

This repository is a Cargo workspace rewriting `gemini-workspace` in Rust:

- `crates/gw-core`: Core configuration (`config.rs`), SQLite persistence & migrations (`db.rs`), OAuth 2.1 provider/router/middleware (`oauth.rs`), and OAuth approval HTML UI (`web.rs`).
- `crates/gw-tools`: Deterministic local file, search, command execution, skills scanner, and lightweight MCP JSON-RPC 2.0 handler (`stdio` + Axum HTTP).
- `crates/gw-server`: Thin binary crate producing both `agent-workspace-mcp` and `gemini-workspace-rs` (`serve`, `stdio`, `doctor`), sharing the exact same entrypoint and runtime.

## Compatibility Invariants

- **Config**: Reads `~/.gemini-workspace/config.jsonc` (or `GEMINI_WORKSPACE_CONFIG_DIR`) and `auth.json` with full JSONC comment + trailing-comma support and passthrough of legacy fields.
- **SQLite**: Uses `<stateDir>/gemini-workspace.sqlite` with `WAL`, `NORMAL`, `busy_timeout = 5000`, `foreign_keys = ON`, and idempotent schema compatible with existing `devspace_schema_migrations` rows.
- **OAuth 2.1**:
  - Tokens are stored as base64url(no-pad) SHA-256 digests (`oauth_access_tokens`, `oauth_refresh_tokens`).
  - Refresh-token rotation enforces the configured `refreshTokenGraceSeconds` (default `300s`) using `min(expires_at, now + grace)` inside an `IMMEDIATE` transaction.
  - `/authorize` validates `owner_token` using constant-time comparison (`subtle::ConstantTimeEq`).
  - `/token` enforces PKCE `S256` for `authorization_code` grants.

## Verification

```bash
cargo test --workspace -j 4
cargo clippy --workspace --all-targets -j 4 -- -D warnings
cargo build --release -j 4
```
