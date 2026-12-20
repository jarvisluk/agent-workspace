# agent-workspace

[![License: MIT-NC (Non-Commercial)](https://img.shields.io/badge/License-MIT--NC%20(Non--Commercial)-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)
[![MCP](https://img.shields.io/badge/Protocol-MCP%202025--03--26-purple.svg)](https://modelcontextprotocol.io/)
[![OAuth 2.1](https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20PKCE%20S256-green.svg)](https://oauth.net/2.1/)

**English** | [简体中文](README.zh-CN.md)

Formerly `gemini-workspace-rs` — a high-performance, single-binary **Rust** **Agent Workspace MCP** server for **Gemini Web**, **Pebble**, **Claude Code**, **Codex**, **OpenCode**, and any Model Context Protocol client. Ships both the neutral `agent-workspace-mcp` binary and the drop-in `gemini-workspace-rs` alias with **OAuth 2.1 (PKCE S256 + RFC 7591 Dynamic Client Registration)**, SQLite WAL persistence, and deterministic local developer tools.

Designed as a **zero-rebind drop-in replacement** for the Node.js `gemini-workspace` server: swap the binary, point it at the exact same `~/.gemini-workspace` config and `~/.gemini-workspace/gemini-workspace.sqlite` database, and every existing Gemini OAuth client and refresh token keeps working seamlessly.

---

## Highlights

- **Zero-Rebind Drop-In Compatibility**: Reads the exact same `config.jsonc`, `auth.json`, and `gemini-workspace.sqlite` schema (including `devspace_schema_migrations`, SHA-256 unpadded base64url token digests, and 300s refresh-token rotation grace windows).
- **Single ~6.4 MB Native Binary**: Zero Node.js runtime, zero native addon rebuilds, bundled SQLite (`rusqlite`), instant startup, and minimal memory footprint.
- **Hardened OAuth 2.1 + PKCE Server**: Built on `axum` with RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration, constant-time `owner_token` verification (`subtle`), and a lock-free `DashMap` + `ahash` Bearer token cache (`~94 ns/op`).
- **Deterministic High-Throughput MCP Tools**: 10 local tools (`read_file`, `write_file`, `edit_file`, `apply_edits`, `read_slices`, `quick_outline`, `batch_search`, `run_command`, `run_checks`, `manage_task`) with SIMD newline scanning (`memchr`), parallel search (`rayon` + `ignore`), and zero-copy pre-serialized `tools/list` JSON-RPC framing (`~1.75M ops/s`).
- **Local Skills Auto-Discovery**: Automatically scans `~/.agents/skills`, `~/.claude/skills`, `~/.codex/skills`, `~/.gemini-workspace/skills`, and custom paths for `SKILL.md` frontmatter and injects them into MCP `initialize` instructions.
- **Dual Transport**: Run as an authenticated HTTP server (`serve`) or over stdin/stdout (`stdio`), plus a built-in `doctor` diagnostic command.

---

## Architecture

```
agent-workspace/
├── crates/
│   ├── gw-core/     # JSONC config loader, SQLite WAL OAuth store, OAuth 2.1 Axum router,
│   │                # lock-free Bearer verifier middleware, dark-mode consent HTML UI
│   ├── gw-tools/    # Deterministic file/search/edit/command/skills tools + MCP JSON-RPC 2.0
│   │                # zero-copy handler (stdio & Axum HTTP)
│   └── gw-server/   # Thin CLI binaries (`agent-workspace-mcp` & `gemini-workspace-rs`:
│                    # serve | stdio | doctor) sharing the same entrypoint
└── Cargo.toml       # Unified workspace with thin-LTO stripped release profile
```

### HTTP Endpoints (`serve`)

| Endpoint | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /.well-known/oauth-authorization-server` | Public | RFC 8414 OAuth 2.1 server metadata |
| `GET /.well-known/oauth-protected-resource` | Public | RFC 9728 protected resource metadata |
| `GET /.well-known/oauth-protected-resource/mcp` | Public | RFC 9728 MCP-scoped resource metadata |
| `POST /register` | Public | RFC 7591 Dynamic Client Registration (host-allowlisted) |
| `GET, POST /authorize` | Owner Token | Consent UI + authorization code issuance (PKCE `S256`) |
| `POST /token` | PKCE / Refresh | `authorization_code` & `refresh_token` grants with grace rotation |
| `POST /revoke` | Token | Token revocation |
| `GET /healthz` | Public | Lightweight JSON health check (active sessions & skills count) |
| `POST, DELETE /mcp` | **Bearer OAuth** | Protected MCP JSON-RPC 2.0 endpoint (`2025-03-26`) |

---

## Quickstart

### Build from Source

Requires Rust (`cargo` + `rustc`, 2021 edition).

```bash
git clone https://github.com/jarvisluk/agent-workspace.git
cd agent-workspace
cargo build --release -j 4
```

The compiled binaries are at `./target/release/agent-workspace-mcp` and `./target/release/gemini-workspace-rs` (identical functionality; `gemini-workspace-rs` can also be symlinked to `agent-workspace-mcp`).

#### macOS Code Signing (Preserve TCC Permissions Across Rebuilds)

Ad-hoc `linker-signed` binaries pin macOS TCC grants to `cdhash`, so every rebuild prompts again. On macOS, sign the installed binary with a stable Developer ID identity and fixed identifier so TCC anchors on `identifier` + `subject.OU` instead:

```bash
codesign --force --options runtime --timestamp \
  --identifier "dev.agent-workspace-mcp.server" \
  --sign "Developer ID Application: <Name> (<TEAM_ID>)" \
  ~/.local/bin/agent-workspace-mcp
codesign -d -r- ~/.local/bin/agent-workspace-mcp
```

### CLI Commands

```bash
# Inspect config, SQLite OAuth clients/tokens, discovered skills, and MCP tools
./target/release/agent-workspace-mcp doctor

# Start the HTTP MCP + OAuth 2.1 server (default subcommand)
./target/release/agent-workspace-mcp serve

# Run MCP over stdio (no HTTP / OAuth required)
./target/release/agent-workspace-mcp stdio

# macOS TCC permission onboarding & reset (Linux reports unsupported cleanly)
./target/release/agent-workspace-mcp permissions status
./target/release/agent-workspace-mcp permissions guide --permission screen_recording
./target/release/agent-workspace-mcp permissions open accessibility
./target/release/agent-workspace-mcp permissions reset all --bundle-id dev.agent-workspace-mcp.server
```

#### macOS Drag-to-Grant Helper App

On macOS, build and Developer-ID sign the floating drag-to-grant panel (`Screen Recording`, `Accessibility`, `Full Disk Access`, and `Files & Folders`) modeled after Pebble's TCC onboarding flow:

```bash
./scripts/build-macos-permissions-app.sh
# Optional automated UI snapshot verification on macOS:
~/.local/bin/AgentWorkspacePermissions.app/Contents/MacOS/AgentWorkspacePermissions \
  --binary ~/.local/bin/agent-workspace-mcp \
  --bundle-id dev.agent-workspace-mcp.server \
  --snapshot /tmp/agent-workspace-permissions.png
```

### Universal MCP `stdio` Client Configuration

Use `agent-workspace-mcp stdio` directly with any MCP-compatible agent client (no HTTP server or OAuth setup required):

#### Pebble

Add to your Pebble MCP configuration:

```json
{
  "mcpServers": {
    "agent-workspace": {
      "command": "agent-workspace-mcp",
      "args": ["stdio"]
    }
  }
}
```

#### Claude Code

```bash
claude mcp add agent-workspace -- agent-workspace-mcp stdio
```

Or in `.mcp.json` / `~/.claude.json`:

```json
{
  "mcpServers": {
    "agent-workspace": {
      "type": "stdio",
      "command": "agent-workspace-mcp",
      "args": ["stdio"]
    }
  }
}
```

#### Codex

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.agent-workspace]
command = "agent-workspace-mcp"
args = ["stdio"]
```

#### OpenCode

Add to `opencode.json`:

```json
{
  "mcp": {
    "agent-workspace": {
      "type": "local",
      "command": ["agent-workspace-mcp", "stdio"],
      "enabled": true
    }
  }
}
```

### Environment Variables

- `GEMINI_WORKSPACE_CONFIG_DIR`: Override config directory (default: `~/.gemini-workspace`, reading `config.jsonc` and `auth.json`).
- `GEMINI_WORKSPACE_LISTEN_PORT`: Override TCP listen port from `config.jsonc`.
- `GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN`: Override `ownerToken` from `auth.json`.
- `RUST_LOG`: Override log verbosity (e.g. `RUST_LOG=info,gw_core=debug`).

---

## Drop-In Migration from Node.js `gemini-workspace` (Zero Rebinding)

Because `gemini-workspace-rs` shares the exact SQLite schema, `devspace_schema_migrations` version table, and SHA-256 unpadded base64url token hashing with the Node.js server, you do **not** need to re-authorize Gemini Web or recreate OAuth tokens:

1. **Keep your existing Node.js installation** in place as a fallback.
2. **Verify compatibility first** with `doctor` (reads your existing config and SQLite DB without breaking existing clients/tokens):
   ```bash
   gemini-workspace-rs doctor
   ```
3. **Update your service unit** to point `ExecStart` / `ProgramArguments` to `gemini-workspace-rs serve`:
   - **Linux (`systemd --user`)**: Replace the `node .../dist/cli.js serve` line in `~/.config/systemd/user/gemini-workspace.service` with `/path/to/gemini-workspace-rs serve`, then run `systemctl --user daemon-reload && systemctl --user restart gemini-workspace.service`.
   - **macOS (`launchd`)**: Replace `ProgramArguments` in `~/Library/LaunchAgents/dev.gemini-workspace.server.plist` with `["/path/to/gemini-workspace-rs", "serve"]`, then reload with `launchctl kickstart -k gui/$(id -u)/dev.gemini-workspace.server`.
4. **Verify live health**:
   ```bash
   curl -fsS http://127.0.0.1:7676/.well-known/oauth-authorization-server
   curl -fsS http://127.0.0.1:7676/healthz
   ```

---

## Benchmarks (`--release`)

All measurements below were captured in `--release` mode on Apple Silicon (`cargo bench -p gw-core --bench hot_path` using `CLOCK_THREAD_CPUTIME_ID`, and `cargo run --release -p gw-tools --example bench_hotpaths`).

### `gw-core` OAuth & Config Hot Paths

| Benchmark | Unoptimized Baseline | Optimized Rust | Speedup | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `verify_access_token_cached` (`Arc`, DashMap + ahash) | 723.3 ns | **93.9 ns** | **7.70×** | **10.65M ops/s** |
| `verify_access_token` (owned `AuthInfo`) | 723.3 ns | **185.4 ns** | **3.90×** | **5.39M ops/s** |
| `extract_bearer_token` (zero-alloc prefix check) | 25.4 ns | **17.7 ns** | **1.44×** | **56.50M ops/s** |
| `verify_pkce_s256` (stack SHA-256 + `subtle`) | 140.4 ns | **132.3 ns** | **1.06×** | **7.56M ops/s** |
| `canonical_scopes` (1 scope) | 101.7 ns | **30.8 ns** | **3.30×** | **32.43M ops/s** |
| `canonical_scopes` (4 scopes) | 270.4 ns | **74.4 ns** | **3.63×** | **13.44M ops/s** |
| `strip_jsonc` (typical `config.jsonc`, `memchr`) | 2,755.1 ns | **677.8 ns** | **4.06×** | **1.48M ops/s** |
| `sqlite get_access_token` (`prepare_cached` + WAL mmap) | — | **1,446.8 ns** | — | **691K ops/s** |
| `sqlite save_token_pair` (transactional rotation + WAL) | — | **108.1 µs** | — | **9,251 ops/s** |

### `gw-tools` Workspace & MCP Hot Paths

| Benchmark | Latency | Throughput |
| :--- | ---: | ---: |
| `mcp tools/list` (`handle_jsonrpc_bytes`, pre-serialized) | **0.0006 ms/op** | **1,752,613 ops/s** |
| `read_file` (lines 1–50 of a 20 MiB log file, SIMD window) | **0.030 ms/op** | **33,747 ops/s** |
| `read_slices` (30 outlines + 30 slices) | **0.039 ms/op** | **25,469 ops/s** |
| `batch_search` (real repository, 4 parallel queries) | **0.240 ms/op** | **4,174 ops/s** |
| `apply_edits` (10 × 180 KB files, atomic `dryRun`) | **0.360 ms/op** | **2,775 ops/s** |
| `batch_search` (1,000-file synthetic workspace, 4 queries) | **1.830 ms/op** | **547 ops/s** |

---

## Development & Verification

```bash
cargo test --workspace -j 4
cargo clippy --workspace --all-targets -j 4 -- -D warnings
cargo bench -p gw-core --bench hot_path
cargo run --release -p gw-tools --example bench_hotpaths
```

## License

[MIT-NC (Non-Commercial)](LICENSE)
