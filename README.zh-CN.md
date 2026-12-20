# agent-workspace

[![License: MIT-NC (禁止商用)](https://img.shields.io/badge/License-MIT--NC%20(Non--Commercial)-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)
[![MCP](https://img.shields.io/badge/Protocol-MCP%202025--03--26-purple.svg)](https://modelcontextprotocol.io/)
[![OAuth 2.1](https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20PKCE%20S256-green.svg)](https://oauth.net/2.1/)

[English](README.md) | **简体中文**

原名 `gemini-workspace-rs` —— 高性能单二进制 **Rust** 通用 **Agent Workspace MCP** 服务器，同时面向 **Gemini Web**、**Pebble**、**Claude Code**、**Codex**、**OpenCode** 及各类 Model Context Protocol 客户端。提供中立入口 `agent-workspace-mcp` 与向后兼容入口 `gemini-workspace-rs`，内置 **OAuth 2.1（PKCE S256 + RFC 7591 动态客户端注册）**、SQLite WAL 持久化及确定性本地开发工具集。

本仓库同时作为 Node.js 版 `gemini-workspace` 的**零重绑（Zero-Rebind）平滑替换**：直接替换服务进程，复用原有的 `~/.gemini-workspace` 配置文件与 `~/.gemini-workspace/gemini-workspace.sqlite` 数据库，所有已绑定的 Gemini OAuth 客户端与刷新令牌无需重新授权即可无缝延续。

---

## 核心特性

- **零重绑平滑迁移**：100% 兼容原有的 `config.jsonc`、`auth.json` 以及 `gemini-workspace.sqlite` 数据库表结构（含 `devspace_schema_migrations`、无填充 base64url SHA-256 令牌摘要，以及 300 秒 Refresh Token 轮换宽限期）。
- **单文件原生二进制（约 6.4 MB）**：无需 Node.js 运行时、无需原生扩展编译，内置静态链接 SQLite（`rusqlite`），毫秒级冷启动与极低常驻内存。
- **加固的 OAuth 2.1 + PKCE 服务**：基于 `axum` 实现 RFC 9728 受保护资源元数据、RFC 8414 授权服务器元数据、RFC 7591 动态客户端注册、常量时间 `owner_token` 校验（`subtle`），以及无锁 `DashMap` + `ahash` Bearer 令牌缓存（约 `94 ns/op`）。
- **高吞吐确定性本地工具集**：内置 10 个核心 MCP 工具（`read_file`、`write_file`、`edit_file`、`apply_edits`、`read_slices`、`quick_outline`、`batch_search`、`run_command`、`run_checks`、`manage_task`），采用 SIMD 换行扫描（`memchr`）、并行文件搜索（`rayon` + `ignore`）与预序列化零拷贝 `tools/list` JSON-RPC 响应（约 `175 万 ops/s`）。
- **本地 Skills 自动发现**：自动扫描 `~/.agents/skills`、`~/.claude/skills`、`~/.codex/skills`、`~/.gemini-workspace/skills` 及自定义目录中的 `SKILL.md` 元数据，并在 MCP `initialize` 阶段自动注入系统指令。
- **双传输模式与健康诊断**：同时支持带 OAuth 保护的 HTTP 服务模式（`serve`）、标准输入输出模式（`stdio`）以及一键巡检命令（`doctor`）。

---

## 项目架构

```
agent-workspace/
├── crates/
│   ├── gw-core/     # JSONC 配置加载、SQLite WAL OAuth 存储、OAuth 2.1 Axum 路由、
│   │                # 无锁 Bearer 鉴权中间件、深色主题 OAuth 授权确认页
│   ├── gw-tools/    # 确定性文件/搜索/编辑/命令/Skills 工具集 + 零拷贝 MCP JSON-RPC 2.0 处理器
│   └── gw-server/   # 轻量级可执行入口（`agent-workspace-mcp` 与 `gemini-workspace-rs`：
│                    # serve | stdio | doctor，共享同一入口实现）
└── Cargo.toml       # 统一 Cargo Workspace（开启 thin-LTO 与符号裁剪）
```

### HTTP 接口一览（`serve`）

| 路径 | 鉴权方式 | 用途 |
| :--- | :--- | :--- |
| `GET /.well-known/oauth-authorization-server` | 公开 | RFC 8414 OAuth 2.1 授权服务器元数据 |
| `GET /.well-known/oauth-protected-resource` | 公开 | RFC 9728 受保护资源元数据 |
| `GET /.well-known/oauth-protected-resource/mcp` | 公开 | RFC 9728 MCP 路径资源元数据 |
| `POST /register` | 公开 | RFC 7591 动态客户端注册（校验回调域名白名单） |
| `GET, POST /authorize` | Owner Token | 深色主题授权确认页与 PKCE `S256` 授权码签发 |
| `POST /token` | PKCE / Refresh | `authorization_code` 与带宽限期轮换的 `refresh_token` 换取 |
| `POST /revoke` | Token | 令牌吊销 |
| `GET /healthz` | 公开 | 轻量级 JSON 健康检查（活跃会话数与 Skills 数量） |
| `POST, DELETE /mcp` | **Bearer OAuth** | 受保护的 MCP JSON-RPC 2.0 端点（`2025-03-26`） |

---

## 快速开始

### 从源码编译

需安装 Rust 工具链（`cargo` + `rustc`，2021 edition）。

```bash
git clone https://github.com/jarvisluk/agent-workspace.git
cd agent-workspace
cargo build --release -j 4
```

编译产物位于 `./target/release/agent-workspace-mcp` 与 `./target/release/gemini-workspace-rs`（功能完全一致，`gemini-workspace-rs` 亦可软链接至 `agent-workspace-mcp`）。

#### macOS 代码签名（避免每次重编丢失 TCC 权限）

仅含 ad-hoc `linker-signed` 的二进制会将 macOS TCC 授权绑定到 `cdhash`，导致每次重新编译都失效。在 macOS 上建议使用固定的 Developer ID 证书与 Identifier 签名，让 TCC 锚定到 `identifier` + `subject.OU`：

```bash
codesign --force --options runtime --timestamp \
  --identifier "dev.agent-workspace-mcp.server" \
  --sign "Developer ID Application: <Name> (<TEAM_ID>)" \
  ~/.local/bin/agent-workspace-mcp
codesign -d -r- ~/.local/bin/agent-workspace-mcp
```

### 常用命令

```bash
# 巡检配置、SQLite 中的 OAuth 客户端与令牌数量、本地 Skills 与 MCP 工具列表
./target/release/agent-workspace-mcp doctor

# 启动 HTTP MCP + OAuth 2.1 服务器（默认子命令）
./target/release/agent-workspace-mcp serve

# 以 stdio 模式运行 MCP（无需 HTTP / OAuth）
./target/release/agent-workspace-mcp stdio

# macOS TCC 权限巡检、拖动授权引导与换签名重置（Linux 下自动报告 unsupported）
./target/release/agent-workspace-mcp permissions status
./target/release/agent-workspace-mcp permissions guide --permission screen_recording
./target/release/agent-workspace-mcp permissions open accessibility
./target/release/agent-workspace-mcp permissions reset all --bundle-id dev.agent-workspace-mcp.server
```

#### macOS 拖动授权引导应用

在 macOS 上可编译并使用 Developer ID 签名悬浮拖动授权面板（覆盖屏幕录制、辅助功能、完全磁盘访问及文件与文件夹，复刻 Pebble 的 TCC 引导与重置流程）：

```bash
./scripts/build-macos-permissions-app.sh
# 可选：在 macOS 上导出 UI 截图用于验证
~/.local/bin/AgentWorkspacePermissions.app/Contents/MacOS/AgentWorkspacePermissions \
  --binary ~/.local/bin/agent-workspace-mcp \
  --bundle-id dev.agent-workspace-mcp.server \
  --snapshot /tmp/agent-workspace-permissions.png
```

### 通用 MCP `stdio` 客户端配置

以下客户端可直接以 `agent-workspace-mcp stdio` 方式接入（无需启动 HTTP 服务或配置 OAuth）：

#### Pebble

在 Pebble MCP 配置中添加：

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

或在 `.mcp.json` / `~/.claude.json` 中添加：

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

在 `~/.codex/config.toml` 中添加：

```toml
[mcp_servers.agent-workspace]
command = "agent-workspace-mcp"
args = ["stdio"]
```

#### OpenCode

在 `opencode.json` 中添加：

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

### 环境变量

- `GEMINI_WORKSPACE_CONFIG_DIR`：覆盖配置目录路径（默认 `~/.gemini-workspace`，读取 `config.jsonc` 和 `auth.json`）。
- `GEMINI_WORKSPACE_LISTEN_PORT`：覆盖 `config.jsonc` 中的监听端口。
- `GEMINI_WORKSPACE_OAUTH_OWNER_TOKEN`：覆盖 `auth.json` 中的 `ownerToken`。
- `RUST_LOG`：自定义日志级别（例如 `RUST_LOG=info,gw_core=debug`）。

---

## 从 Node.js 版平滑迁移（无需重新绑定 Gemini）

由于 `gemini-workspace-rs` 与原 Node.js 版本共享完全一致的 SQLite 表结构、`devspace_schema_migrations` 迁移记录及 SHA-256 无填充 base64url 令牌哈希规则，切换时**无需在 Gemini Web 中重新授权**：

1. **保留原有 Node.js 目录**，便于随时秒级回滚。
2. **先运行 `doctor` 验证兼容性**（校验配置并确认已有客户端与刷新令牌完整可读）：
   ```bash
   gemini-workspace-rs doctor
   ```
3. **更新常驻服务启动命令**为 `gemini-workspace-rs serve`：
   - **Linux (`systemd --user`)**：将 `~/.config/systemd/user/gemini-workspace.service` 中的 `ExecStart` 替换为 `/path/to/gemini-workspace-rs serve`，然后执行 `systemctl --user daemon-reload && systemctl --user restart gemini-workspace.service`。
   - **macOS (`launchd`)**：将 `~/Library/LaunchAgents/dev.gemini-workspace.server.plist` 中的 `ProgramArguments` 替换为 `["/path/to/gemini-workspace-rs", "serve"]`，并执行 `launchctl kickstart -k gui/$(id -u)/dev.gemini-workspace.server`。
4. **验证服务状态**：
   ```bash
   curl -fsS http://127.0.0.1:7676/.well-known/oauth-authorization-server
   curl -fsS http://127.0.0.1:7676/healthz
   ```

---

## 性能基准测试（`--release`）

以下数据均在 Apple Silicon 上以 `--release` 模式实测获得（`cargo bench -p gw-core --bench hot_path` 使用 `CLOCK_THREAD_CPUTIME_ID`，以及 `cargo run --release -p gw-tools --example bench_hotpaths`）。

### `gw-core` OAuth 与配置热路径

| 测试项 | 优化前基线 | 优化后 Rust | 加速比 | 吞吐量 |
| :--- | ---: | ---: | ---: | ---: |
| `verify_access_token_cached`（`Arc`，DashMap + ahash） | 723.3 ns | **93.9 ns** | **7.70×** | **1,065 万 ops/s** |
| `verify_access_token`（所有权 `AuthInfo`） | 723.3 ns | **185.4 ns** | **3.90×** | **539 万 ops/s** |
| `extract_bearer_token`（零分配前缀解析） | 25.4 ns | **17.7 ns** | **1.44×** | **5,650 万 ops/s** |
| `verify_pkce_s256`（栈上 SHA-256 + `subtle`） | 140.4 ns | **132.3 ns** | **1.06×** | **756 万 ops/s** |
| `canonical_scopes`（1 个 scope） | 101.7 ns | **30.8 ns** | **3.30×** | **3,243 万 ops/s** |
| `canonical_scopes`（4 个 scope） | 270.4 ns | **74.4 ns** | **3.63×** | **1,344 万 ops/s** |
| `strip_jsonc`（典型 `config.jsonc`，`memchr`） | 2,755.1 ns | **677.8 ns** | **4.06×** | **148 万 ops/s** |
| `sqlite get_access_token`（`prepare_cached` + WAL mmap） | — | **1,446.8 ns** | — | **69.1 万 ops/s** |
| `sqlite save_token_pair`（事务轮换 + WAL） | — | **108.1 µs** | — | **9,251 ops/s** |

### `gw-tools` 工作区与 MCP 热路径

| 测试项 | 平均耗时 | 吞吐量 |
| :--- | ---: | ---: |
| `mcp tools/list`（`handle_jsonrpc_bytes`，预序列化零拷贝） | **0.0006 ms/op** | **1,752,613 ops/s** |
| `read_file`（20 MiB 日志第 1–50 行，SIMD 窗口扫描） | **0.030 ms/op** | **33,747 ops/s** |
| `read_slices`（30 份大纲 + 30 份切片） | **0.039 ms/op** | **25,469 ops/s** |
| `batch_search`（真实代码库，4 路并行查询） | **0.240 ms/op** | **4,174 ops/s** |
| `apply_edits`（10 × 180 KB 文件，原子 `dryRun`） | **0.360 ms/op** | **2,775 ops/s** |
| `batch_search`（1,000 文件合成工作区，4 路并行查询） | **1.830 ms/op** | **547 ops/s** |

---

## 开发与验证

```bash
cargo test --workspace -j 4
cargo clippy --workspace --all-targets -j 4 -- -D warnings
cargo bench -p gw-core --bench hot_path
cargo run --release -p gw-tools --example bench_hotpaths
```

## 许可证

[MIT-NC（禁止商用）](LICENSE)
