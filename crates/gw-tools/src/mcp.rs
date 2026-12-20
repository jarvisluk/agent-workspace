//! Lightweight JSON-RPC 2.0 MCP protocol handler supporting both stdio and
//! HTTP (`axum::Router`) mounting.
//!
//! Hot-path optimizations:
//! - Pre-serialized static JSON bytes for `tools/list` (`Arc<[u8]>`).
//! - Fast-path `handle_jsonrpc_bytes` avoiding `serde_json::Value` tree allocation
//!   and schema re-serialization on `tools/list`, `ping`, and `initialize`.
//!
//! Note: Code Mode (`execute` / `poll_execution` / `cancel_execution` JS engine)
//! is intentionally deferred to an optional phase-2 crate (e.g. `gw-codemode`).

use std::collections::HashSet;
use std::convert::Infallible;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::batch_search::execute_batch_search;
use crate::command::{
    execute_run_checks, CommandManager, DEFAULT_HOLD_MS, DEFAULT_SESSION_IDLE_TTL_MS,
};
use crate::files::{
    execute_apply_edits, execute_edit_file, execute_quick_outline, execute_read_file,
    execute_read_slices, execute_write_file, FileToolOutput,
};
use crate::skills::{
    discover_local_skills, format_skills_for_instructions, DiscoveredSkill, SkillsDiscoveryConfig,
};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const MCP_SESSION_HEADER: &str = "mcp-session-id";

#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub name: String,
    pub version: String,
    pub machine_name: String,
    pub state_root: PathBuf,
    pub default_workspace: PathBuf,
    pub hold_ms: u64,
    pub session_idle_ttl_ms: u64,
    pub skills: SkillsDiscoveryConfig,
    pub auto_approve_tools: HashSet<String>,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
        let state_root = std::env::temp_dir().join("agent-workspace-mcp");
        Self {
            name: "agent-workspace".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            machine_name: "local".to_string(),
            state_root,
            default_workspace: cwd,
            hold_ms: DEFAULT_HOLD_MS,
            session_idle_ttl_ms: DEFAULT_SESSION_IDLE_TTL_MS,
            skills: SkillsDiscoveryConfig::default(),
            auto_approve_tools: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolDefinition {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

#[derive(Deserialize)]
struct LiteJsonRpcRequest<'a> {
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(borrow)]
    method: Option<&'a str>,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
}

/// Core MCP JSON-RPC 2.0 request handler shared by both stdio and HTTP transports.
pub struct McpHandler {
    config: McpServerConfig,
    commands: CommandManager,
    discovered_skills: Vec<DiscoveredSkill>,
    instructions: String,
    tools: Vec<McpToolDefinition>,
    /// Pre-serialized `{"tools":[...]}` JSON bytes for zero-allocation `tools/list`.
    tools_list_result_bytes: Arc<[u8]>,
    /// Cached `serde_json::Value` for callers using `handle_jsonrpc`.
    tools_list_result_value: Value,
}

impl McpHandler {
    pub fn new(config: McpServerConfig) -> Self {
        let commands = CommandManager::with_session_ttl(
            config.state_root.clone(),
            config.default_workspace.clone(),
            config.hold_ms,
            Duration::from_millis(config.session_idle_ttl_ms.max(1_000)),
        );
        let discovered_skills = discover_local_skills(&config.skills);
        let skills_section = format_skills_for_instructions(&discovered_skills);
        let instructions = build_server_instructions(&config, &skills_section);
        let tools = build_tool_definitions(&config.auto_approve_tools);
        let tools_list_result_value = json!({ "tools": &tools });
        let tools_list_result_bytes: Arc<[u8]> = serde_json::to_vec(&tools_list_result_value)
            .expect("tools list serialization cannot fail")
            .into();

        Self {
            config,
            commands,
            discovered_skills,
            instructions,
            tools,
            tools_list_result_bytes,
            tools_list_result_value,
        }
    }

    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }

    pub fn discovered_skills(&self) -> &[DiscoveredSkill] {
        &self.discovered_skills
    }

    pub fn instructions(&self) -> &str {
        &self.instructions
    }

    pub fn tools(&self) -> &[McpToolDefinition] {
        &self.tools
    }

    pub fn active_session_count(&self) -> usize {
        self.commands.active_session_count()
    }

    pub fn evict_idle_sessions(&self) -> usize {
        self.commands.evict_idle_sessions()
    }

    pub fn drop_session(&self, session_id: &str) {
        self.commands.drop_session(session_id);
    }

    /// Zero-copy fast-path JSON-RPC handler operating directly on raw UTF-8 JSON bytes.
    /// Avoids building a `serde_json::Value` tree or re-serializing `tools/list` schemas.
    pub async fn handle_jsonrpc_bytes(
        &self,
        incoming_session_id: Option<&str>,
        raw_req: &[u8],
    ) -> (Option<Vec<u8>>, Option<String>) {
        let trimmed = trim_ascii_whitespace(raw_req);
        if trimmed.is_empty() {
            return (
                Some(jsonrpc_error_bytes(b"null", -32700, "Parse error")),
                None,
            );
        }

        // Batch array falls back to general Value handler
        if trimmed[0] == b'[' {
            return match serde_json::from_slice::<Value>(trimmed) {
                Ok(v) => {
                    let (resp, sid) = self.handle_jsonrpc(incoming_session_id, v).await;
                    let bytes = resp.and_then(|r| serde_json::to_vec(&r).ok());
                    (bytes, sid)
                }
                Err(_) => (
                    Some(jsonrpc_error_bytes(b"null", -32700, "Parse error")),
                    None,
                ),
            };
        }

        let req: LiteJsonRpcRequest<'_> = match serde_json::from_slice(trimmed) {
            Ok(r) => r,
            Err(_) => {
                return (
                    Some(jsonrpc_error_bytes(b"null", -32700, "Parse error")),
                    None,
                );
            }
        };

        let Some(method) = req.method else {
            return match req.id {
                Some(id) => (
                    Some(jsonrpc_error_bytes(
                        id.get().as_bytes(),
                        -32600,
                        "Invalid Request",
                    )),
                    None,
                ),
                None => (None, None),
            };
        };

        // Notifications have no `id`
        let Some(req_id) = req.id else {
            return (None, None);
        };
        let id_bytes = req_id.get().as_bytes();

        match method {
            // Ultra-fast static pre-serialized `tools/list` splice!
            "tools/list" => {
                let mut out =
                    Vec::with_capacity(32 + id_bytes.len() + self.tools_list_result_bytes.len());
                out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
                out.extend_from_slice(id_bytes);
                out.extend_from_slice(br#","result":"#);
                out.extend_from_slice(&self.tools_list_result_bytes);
                out.push(b'}');
                (Some(out), None)
            }
            "ping" => {
                let mut out = Vec::with_capacity(36 + id_bytes.len());
                out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
                out.extend_from_slice(id_bytes);
                out.extend_from_slice(br#","result":{}}"#);
                (Some(out), None)
            }
            "initialize" => {
                let params: Value = req
                    .params
                    .and_then(|p| serde_json::from_str(p.get()).ok())
                    .unwrap_or(Value::Null);
                let (result, new_sid) = self.build_initialize_result(incoming_session_id, &params);
                let result_bytes = serde_json::to_vec(&result).unwrap_or_else(|_| b"{}".to_vec());
                let mut out = Vec::with_capacity(32 + id_bytes.len() + result_bytes.len());
                out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
                out.extend_from_slice(id_bytes);
                out.extend_from_slice(br#","result":"#);
                out.extend_from_slice(&result_bytes);
                out.push(b'}');
                (Some(out), new_sid)
            }
            "tools/call" => {
                let params: Value = req
                    .params
                    .and_then(|p| serde_json::from_str(p.get()).ok())
                    .unwrap_or(Value::Null);
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return (
                        Some(jsonrpc_error_bytes(
                            id_bytes,
                            -32602,
                            "Invalid params: missing tool 'name'",
                        )),
                        None,
                    );
                };
                let empty_obj = json!({});
                let tool_args = params.get("arguments").unwrap_or(&empty_obj);
                let session_key = incoming_session_id.unwrap_or("stateless");
                let call_result = self.call_tool(session_key, tool_name, tool_args).await;
                let result_bytes =
                    serde_json::to_vec(&call_result).unwrap_or_else(|_| b"{}".to_vec());
                let mut out = Vec::with_capacity(32 + id_bytes.len() + result_bytes.len());
                out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
                out.extend_from_slice(id_bytes);
                out.extend_from_slice(br#","result":"#);
                out.extend_from_slice(&result_bytes);
                out.push(b'}');
                (Some(out), None)
            }
            _ => (
                Some(jsonrpc_error_bytes(
                    id_bytes,
                    -32601,
                    &format!("Method not found: {method}"),
                )),
                None,
            ),
        }
    }

    /// Handles a parsed JSON-RPC 2.0 payload (single object or batch array).
    /// Returns `(optional_json_response, optional_new_session_id)`.
    pub async fn handle_jsonrpc(
        &self,
        incoming_session_id: Option<&str>,
        payload: Value,
    ) -> (Option<Value>, Option<String>) {
        if let Value::Array(items) = payload {
            if items.is_empty() {
                return (
                    Some(jsonrpc_error(Value::Null, -32600, "Invalid Request")),
                    None,
                );
            }
            let mut responses = Vec::new();
            let mut minted_session: Option<String> = None;
            for item in items {
                let eff_sid = minted_session.as_deref().or(incoming_session_id);
                let (resp, new_sid) = self.handle_single_message(eff_sid, item).await;
                if minted_session.is_none() {
                    minted_session = new_sid;
                }
                if let Some(r) = resp {
                    responses.push(r);
                }
            }
            if responses.is_empty() {
                (None, minted_session)
            } else {
                (Some(Value::Array(responses)), minted_session)
            }
        } else {
            self.handle_single_message(incoming_session_id, payload)
                .await
        }
    }

    async fn handle_single_message(
        &self,
        incoming_session_id: Option<&str>,
        msg: Value,
    ) -> (Option<Value>, Option<String>) {
        let Some(obj) = msg.as_object() else {
            return (
                Some(jsonrpc_error(Value::Null, -32600, "Invalid Request")),
                None,
            );
        };

        let id = obj.get("id").cloned();
        let method = match obj.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                return match id {
                    Some(req_id) => (Some(jsonrpc_error(req_id, -32600, "Invalid Request")), None),
                    None => (None, None),
                };
            }
        };

        let Some(req_id) = id else {
            return (None, None);
        };

        match method {
            "initialize" => {
                let params = obj.get("params").unwrap_or(&Value::Null);
                let (result, new_sid) = self.build_initialize_result(incoming_session_id, params);
                (Some(jsonrpc_ok(req_id, result)), new_sid)
            }
            "ping" => (Some(jsonrpc_ok(req_id, json!({}))), None),
            "tools/list" => (
                Some(jsonrpc_ok(req_id, self.tools_list_result_value.clone())),
                None,
            ),
            "tools/call" => {
                let params = obj.get("params").unwrap_or(&Value::Null);
                let tool_name = match params.get("name").and_then(Value::as_str) {
                    Some(n) => n,
                    None => {
                        return (
                            Some(jsonrpc_error(
                                req_id,
                                -32602,
                                "Invalid params: missing tool 'name'",
                            )),
                            None,
                        );
                    }
                };
                let empty_obj = json!({});
                let tool_args = params.get("arguments").unwrap_or(&empty_obj);
                let session_key = incoming_session_id.unwrap_or("stateless");
                let call_result = self.call_tool(session_key, tool_name, tool_args).await;
                (Some(jsonrpc_ok(req_id, call_result)), None)
            }
            _ => (
                Some(jsonrpc_error(
                    req_id,
                    -32601,
                    &format!("Method not found: {method}"),
                )),
                None,
            ),
        }
    }

    fn build_initialize_result(
        &self,
        incoming_session_id: Option<&str>,
        params: &Value,
    ) -> (Value, Option<String>) {
        let client_proto = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_VERSION);
        let negotiated = if client_proto.is_empty() {
            MCP_PROTOCOL_VERSION
        } else {
            client_proto
        };

        let new_session_id = if incoming_session_id.is_none() {
            Some(Uuid::new_v4().to_string())
        } else {
            None
        };

        let result = json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": self.config.name,
                "version": self.config.version,
            },
            "instructions": self.instructions,
        });
        (result, new_session_id)
    }

    pub async fn call_tool(&self, session_id: &str, name: &str, args: &Value) -> Value {
        let mut suppress_notice_task_id: Option<String> = None;

        let outcome: Result<FileToolOutput, String> = match name {
            "read_file" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || execute_read_file(&args))
                    .await
                    .unwrap_or_else(|e| Err(format!("read_file task failed: {e}")))
            }
            "write_file" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || execute_write_file(&args))
                    .await
                    .unwrap_or_else(|e| Err(format!("write_file task failed: {e}")))
            }
            "edit_file" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || execute_edit_file(&args))
                    .await
                    .unwrap_or_else(|e| Err(format!("edit_file task failed: {e}")))
            }
            "batch_search" => execute_batch_search(args).await,
            "apply_edits" => execute_apply_edits(args).await,
            "read_slices" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || execute_read_slices(&args))
                    .await
                    .unwrap_or_else(|e| Err(format!("read_slices task failed: {e}")))
            }
            "quick_outline" => {
                let args = args.clone();
                tokio::task::spawn_blocking(move || execute_quick_outline(&args))
                    .await
                    .unwrap_or_else(|e| Err(format!("quick_outline task failed: {e}")))
            }
            "run_checks" => execute_run_checks(args).await,
            "run_command" => self.commands.execute_run_command(session_id, args).await,
            "manage_task" => match self.commands.execute_manage_task(session_id, args).await {
                Ok((out, suppress)) => {
                    suppress_notice_task_id = suppress;
                    Ok(out)
                }
                Err(e) => Err(e),
            },
            _ => Err(format!("Unknown tool: {name}")),
        };

        let notices = self
            .commands
            .take_fresh_notices(session_id, suppress_notice_task_id.as_deref());

        match outcome {
            Ok(out) => {
                let text = if notices.is_empty() {
                    out.text
                } else {
                    format!("{}{notices}", out.text)
                };
                let mut content: Vec<Value> = vec![json!({
                    "type": "text",
                    "text": text,
                })];
                for img in out.images {
                    content.push(json!({
                        "type": "image",
                        "data": img.data,
                        "mimeType": img.mime_type,
                    }));
                }
                if out.is_error {
                    json!({ "content": content, "isError": true })
                } else {
                    json!({ "content": content })
                }
            }
            Err(err_msg) => json!({
                "content": [{
                    "type": "text",
                    "text": if notices.is_empty() { err_msg } else { format!("{err_msg}{notices}") },
                }],
                "isError": true,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Stdio Transport (zero-copy bytes fast path)
// ---------------------------------------------------------------------------

pub async fn run_stdio_loop<R, W>(
    handler: Arc<McpHandler>,
    mut reader: R,
    mut writer: W,
) -> anyhow::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = Vec::with_capacity(4096);
    let session_id = "stdio";
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = trim_ascii_whitespace(&line);
        if trimmed.is_empty() {
            continue;
        }
        let (resp_opt, _) = handler
            .handle_jsonrpc_bytes(Some(session_id), trimmed)
            .await;
        if let Some(mut resp_bytes) = resp_opt {
            resp_bytes.push(b'\n');
            writer.write_all(&resp_bytes).await?;
            writer.flush().await?;
        }
    }
    handler.drop_session(session_id);
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP Router (Axum, zero-copy bytes fast path)
// ---------------------------------------------------------------------------

pub fn http_router(handler: Arc<McpHandler>) -> Router {
    mcp_router(handler.clone()).merge(healthz_router(handler))
}

/// Axum router serving only `/mcp` (intended to be wrapped with OAuth Bearer auth middleware).
pub fn mcp_router(handler: Arc<McpHandler>) -> Router {
    Router::new()
        .route("/mcp", any(handle_mcp_http))
        .with_state(handler)
}

/// Axum router serving only `/healthz` (unauthenticated health probe).
pub fn healthz_router(handler: Arc<McpHandler>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .with_state(handler)
}

async fn handle_healthz(State(handler): State<Arc<McpHandler>>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "name": handler.config().name,
        "version": handler.config().version,
        "activeSessions": handler.active_session_count(),
        "skillsCount": handler.discovered_skills().len(),
    }))
}

struct SseReceiverStream(mpsc::Receiver<Result<Event, Infallible>>);

impl Stream for SseReceiverStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostRequestKind {
    ParseError,
    Notification,
    Initialize,
    Request,
}

fn classify_post_request(raw_req: &[u8]) -> PostRequestKind {
    let trimmed = trim_ascii_whitespace(raw_req);
    if trimmed.is_empty() {
        return PostRequestKind::ParseError;
    }
    if trimmed[0] == b'[' {
        return match serde_json::from_slice::<Value>(trimmed) {
            Ok(Value::Array(items)) => {
                if items.iter().all(|item| item.get("id").is_none()) && !items.is_empty() {
                    PostRequestKind::Notification
                } else {
                    PostRequestKind::Request
                }
            }
            _ => PostRequestKind::ParseError,
        };
    }
    match serde_json::from_slice::<LiteJsonRpcRequest<'_>>(trimmed) {
        Ok(req) => {
            if req.id.is_none() {
                PostRequestKind::Notification
            } else if req.method == Some("initialize") {
                PostRequestKind::Initialize
            } else {
                PostRequestKind::Request
            }
        }
        Err(_) => PostRequestKind::ParseError,
    }
}

fn accepts_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

fn attach_session_header(response: &mut Response, sid: Option<String>) {
    if let Some(sid) = sid {
        if let Ok(val) = HeaderValue::from_str(&sid) {
            response
                .headers_mut()
                .insert(HeaderName::from_static(MCP_SESSION_HEADER), val);
        }
    }
}

fn single_event_sse_response(resp_bytes: Vec<u8>) -> Response {
    let payload = String::from_utf8_lossy(&resp_bytes).into_owned();
    let (tx, rx) = mpsc::channel(1);
    let _ = tx.try_send(Ok(Event::default().event("message").data(payload)));
    Sse::new(SseReceiverStream(rx)).into_response()
}

async fn handle_mcp_http(
    State(handler): State<Arc<McpHandler>>,
    method: Method,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let incoming_session_id = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    match method {
        Method::GET => {
            let mut res = (
                StatusCode::METHOD_NOT_ALLOWED,
                Json(jsonrpc_error(Value::Null, -32000, "Method not allowed.")),
            )
                .into_response();
            res.headers_mut().insert(
                axum::http::header::ALLOW,
                HeaderValue::from_static("POST, DELETE"),
            );
            res
        }
        Method::DELETE => {
            if let Some(ref sid) = incoming_session_id {
                handler.drop_session(sid);
            }
            StatusCode::OK.into_response()
        }
        Method::POST => {
            let want_sse = accepts_event_stream(&headers);
            let kind = classify_post_request(&body);

            match kind {
                PostRequestKind::ParseError => {
                    let mut response = (
                        StatusCode::BAD_REQUEST,
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        jsonrpc_error_bytes(b"null", -32700, "Parse error"),
                    )
                        .into_response();
                    attach_session_header(&mut response, incoming_session_id);
                    response
                }
                PostRequestKind::Notification => {
                    let _ = handler
                        .handle_jsonrpc_bytes(incoming_session_id.as_deref(), &body)
                        .await;
                    let mut response = StatusCode::ACCEPTED.into_response();
                    attach_session_header(&mut response, incoming_session_id);
                    response
                }
                PostRequestKind::Initialize => {
                    let (resp_opt, minted_sid) = handler
                        .handle_jsonrpc_bytes(incoming_session_id.as_deref(), &body)
                        .await;
                    let mut response = match resp_opt {
                        Some(resp_bytes) if want_sse => single_event_sse_response(resp_bytes),
                        Some(resp_bytes) => (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            resp_bytes,
                        )
                            .into_response(),
                        None => StatusCode::ACCEPTED.into_response(),
                    };
                    attach_session_header(&mut response, minted_sid.or(incoming_session_id));
                    response
                }
                PostRequestKind::Request if want_sse => {
                    // Streamable HTTP SSE mode (matches @modelcontextprotocol/sdk default):
                    // flush HTTP 200 text/event-stream headers immediately and emit periodic
                    // keepalive comments while the tool call runs.
                    let (tx, rx) = mpsc::channel(2);
                    let handler_bg = Arc::clone(&handler);
                    let sid_bg = incoming_session_id.clone();
                    let body_bg = body;
                    tokio::spawn(async move {
                        let (resp_opt, _) = handler_bg
                            .handle_jsonrpc_bytes(sid_bg.as_deref(), &body_bg)
                            .await;
                        if let Some(resp_bytes) = resp_opt {
                            let payload = String::from_utf8_lossy(&resp_bytes).into_owned();
                            let _ = tx
                                .send(Ok(Event::default().event("message").data(payload)))
                                .await;
                        }
                    });
                    let mut response = Sse::new(SseReceiverStream(rx))
                        .keep_alive(
                            KeepAlive::new()
                                .interval(Duration::from_secs(10))
                                .text("ping"),
                        )
                        .into_response();
                    attach_session_header(&mut response, incoming_session_id);
                    response
                }
                PostRequestKind::Request => {
                    let (resp_opt, minted_sid) = handler
                        .handle_jsonrpc_bytes(incoming_session_id.as_deref(), &body)
                        .await;
                    let mut response = match resp_opt {
                        Some(resp_bytes) => (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            resp_bytes,
                        )
                            .into_response(),
                        None => StatusCode::ACCEPTED.into_response(),
                    };
                    attach_session_header(&mut response, minted_sid.or(incoming_session_id));
                    response
                }
            }
        }
        _ => {
            let mut res = (
                StatusCode::METHOD_NOT_ALLOWED,
                Json(jsonrpc_error(Value::Null, -32000, "Method not allowed.")),
            )
                .into_response();
            res.headers_mut().insert(
                axum::http::header::ALLOW,
                HeaderValue::from_static("POST, DELETE"),
            );
            res
        }
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC helpers, instructions, and tool definitions
// ---------------------------------------------------------------------------

#[inline]
fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn jsonrpc_error_bytes(id_bytes: &[u8], code: i64, message: &str) -> Vec<u8> {
    let msg_json = serde_json::to_string(message).unwrap_or_else(|_| "\"error\"".to_string());
    let mut out = Vec::with_capacity(64 + id_bytes.len() + msg_json.len());
    out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(br#","error":{"code":"#);
    out.extend_from_slice(code.to_string().as_bytes());
    out.extend_from_slice(br#","message":"#);
    out.extend_from_slice(msg_json.as_bytes());
    out.extend_from_slice(b"}}");
    out
}

fn build_server_instructions(config: &McpServerConfig, skills_section: &str) -> String {
    let hold_seconds = (config.hold_ms + 500) / 1_000;
    let mut parts = vec![
        format!("Host: {}.", config.machine_name),
        "These tools run directly on the owner's machine with full local filesystem and shell permissions, matching Antigravity (agy) tool semantics.".to_string(),
        "Always pass absolute file paths to read_file, write_file, and edit_file; no workspace-open step is needed.".to_string(),
        "Before making changes in an unfamiliar repository, check whether AGENTS.md or CLAUDE.md exists at its root with read_file and follow its rules.".to_string(),
        format!("Non-daemon run_command calls automatically wait on the server for up to {hold_seconds} seconds so most commands finish in one call."),
        format!("If run_command exceeds {hold_seconds} seconds and returns a background task id, call manage_task with Action \"status\" and that TaskId: the server holds each status check up to {hold_seconds} seconds until the task finishes."),
        "Completion notices for background tasks in your session are also appended to subsequent tool results.".to_string(),
        "Batch tools (always pass an absolute `cwd`): `batch_search` packs up to 20 text/regex/glob/fuzzy/read-only git queries into one call; `quick_outline` / `read_slices` map symbol line ranges in large files before ranged read_file; `apply_edits` applies atomic multi-hunk edits across files with an optional verify command; `run_checks` runs several independent commands concurrently with compact output.".to_string(),
    ];
    if !skills_section.is_empty() {
        parts.push(skills_section.to_string());
    }
    parts.join("\n\n")
}

fn build_tool_definitions(auto_approve: &HashSet<String>) -> Vec<McpToolDefinition> {
    let cwd_schema = json!({
        "type": "string",
        "description": "Absolute workspace directory (or ~/...)."
    });

    let raw_defs = vec![
        (
            "read_file",
            "Read the contents of a text, image, pdf, or video file. Each read returns at most 800 lines or 46080 bytes.",
            json!({
                "type": "object",
                "properties": {
                    "Path": { "type": "string", "description": "The absolute path of the file to read." },
                    "StartLine": { "type": "integer", "description": "Start line to read (inclusive)." },
                    "EndLine": { "type": "integer", "description": "End line to read (inclusive)." },
                    "ByteOffset": { "type": "integer", "description": "Byte offset into the line range." }
                },
                "required": ["Path"]
            }),
            false,
        ),
        (
            "write_file",
            "Create a new file with the given contents, or append to an existing file when Append is true. Parent directories are created automatically. Fails if the file already exists unless Overwrite or Append is true.",
            json!({
                "type": "object",
                "properties": {
                    "Path": { "type": "string", "minLength": 1, "description": "The absolute path of the file to create." },
                    "Content": { "type": "string", "description": "The full contents to write to the file." },
                    "Overwrite": { "type": "boolean", "description": "Whether to overwrite an existing file." },
                    "Append": { "type": "boolean", "description": "Whether to append Content to the end of the file." }
                },
                "required": ["Path", "Content"]
            }),
            false,
        ),
        (
            "edit_file",
            "Edit an existing file using exact Target/Replacement or atomic Edits list.",
            json!({
                "type": "object",
                "properties": {
                    "Path": { "type": "string", "minLength": 1, "description": "The absolute path of the file to modify." },
                    "Target": { "type": "string", "description": "Exact string to replace." },
                    "Replacement": { "type": "string", "description": "Replacement content." },
                    "Edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "Target": { "type": "string", "minLength": 1 },
                                "Replacement": { "type": "string" }
                            },
                            "required": ["Target", "Replacement"]
                        }
                    }
                },
                "required": ["Path"]
            }),
            false,
        ),
        (
            "run_command",
            "Execute a command in the workspace. Commands that do not finish within the wait time continue running in the background as tasks returning a TaskId.",
            json!({
                "type": "object",
                "properties": {
                    "CommandLine": { "type": "string", "description": "The exact command line string to execute." },
                    "toolSummary": { "type": "string", "description": "Brief 2-5 word noun phrase describing the command task." },
                    "WaitMsBeforeAsync": { "type": "integer", "description": "Milliseconds to wait before backgrounding (500 to 10000)." },
                    "IsDaemon": { "type": "boolean", "description": "Set to true for long-running background daemons." },
                    "NotificationTimeoutSeconds": { "type": "integer", "description": "Optional seconds after which to emit a still-running notice." }
                },
                "required": ["CommandLine", "toolSummary", "WaitMsBeforeAsync"]
            }),
            true,
        ),
        (
            "manage_task",
            "Manage background tasks: 'list', 'status', 'send_input', or 'kill'.",
            json!({
                "type": "object",
                "properties": {
                    "Action": { "type": "string", "enum": ["list", "kill", "status", "send_input"] },
                    "TaskId": { "type": "string" },
                    "Input": { "type": "string" }
                },
                "required": ["Action"]
            }),
            false,
        ),
        (
            "batch_search",
            "Parallel search in one call: literal text, regex, fuzzy paths, glob, read-only git.",
            json!({
                "type": "object",
                "properties": {
                    "cwd": cwd_schema,
                    "queries": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "properties": {
                                "type": { "type": "string", "enum": ["text", "regex", "glob", "fuzzy", "git"] },
                                "pattern": { "type": "string" },
                                "path": { "type": "string" },
                                "glob": { "type": "string" },
                                "fileType": { "type": "string" },
                                "multiline": { "type": "boolean" },
                                "outputMode": { "type": "string", "enum": ["content", "files_with_matches", "count"] },
                                "sortBy": { "type": "string", "enum": ["path", "mtime"] },
                                "caseSensitive": { "type": "boolean" },
                                "contextLines": { "type": "integer", "minimum": 0, "maximum": 5 },
                                "maxResults": { "type": "integer", "minimum": 1, "maximum": 200 }
                            },
                            "required": ["type", "pattern"]
                        }
                    },
                    "maxChars": { "type": "integer", "minimum": 500, "maximum": 32768 }
                },
                "required": ["cwd", "queries"]
            }),
            false,
        ),
        (
            "apply_edits",
            "Atomic multi-file edits with exact target matching in optional 1-based line windows, create/overwrite, dryRun, bestEffort, and optional shell verify.",
            json!({
                "type": "object",
                "properties": {
                    "cwd": cwd_schema,
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 50,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "hunks": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "target": { "type": "string" },
                                            "replacement": { "type": "string" },
                                            "startLine": { "type": "integer", "minimum": 1 },
                                            "endLine": { "type": "integer", "minimum": 1 },
                                            "replaceAll": { "type": "boolean" }
                                        },
                                        "required": ["target", "replacement"]
                                    }
                                },
                                "create": { "type": "string" },
                                "overwrite": { "type": "boolean" }
                            },
                            "required": ["path"]
                        }
                    },
                    "dryRun": { "type": "boolean" },
                    "bestEffort": { "type": "boolean" },
                    "verify": { "type": "string" },
                    "verifyTimeoutSec": { "type": "integer", "minimum": 1, "maximum": 45 },
                    "maxVerifyChars": { "type": "integer", "minimum": 300, "maximum": 24000 }
                },
                "required": ["cwd", "edits"]
            }),
            true,
        ),
        (
            "read_slices",
            "Batch symbol outlines plus small line-range slices across files.",
            json!({
                "type": "object",
                "properties": {
                    "cwd": cwd_schema,
                    "outlines": { "type": "array", "maxItems": 40, "items": { "type": "string" } },
                    "slices": {
                        "type": "array",
                        "maxItems": 30,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "ranges": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": { "type": "array", "minItems": 2, "maxItems": 2, "items": { "type": "integer", "minimum": 1 } }
                                }
                            },
                            "required": ["path", "ranges"]
                        }
                    },
                    "lineRanges": { "type": "array", "maxItems": 30, "items": { "type": "string" } },
                    "maxChars": { "type": "integer", "minimum": 1000, "maximum": 32768 }
                },
                "required": ["cwd"]
            }),
            false,
        ),
        (
            "quick_outline",
            "Symbol/section line-range outlines for large files before ranged read_file.",
            json!({
                "type": "object",
                "properties": {
                    "cwd": cwd_schema,
                    "paths": { "type": "array", "minItems": 1, "maxItems": 40, "items": { "type": "string" } },
                    "maxChars": { "type": "integer", "minimum": 1000, "maximum": 32768 }
                },
                "required": ["cwd", "paths"]
            }),
            false,
        ),
        (
            "run_checks",
            "Run independent non-interactive shell commands concurrently with compact or full output.",
            json!({
                "type": "object",
                "properties": {
                    "cwd": cwd_schema,
                    "commands": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 12,
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "command": { "type": "string" },
                                "cwd": { "type": "string" },
                                "timeoutSec": { "type": "integer", "minimum": 1, "maximum": 45 }
                            },
                            "required": ["command"]
                        }
                    },
                    "concurrency": { "type": "integer", "minimum": 1, "maximum": 8 },
                    "timeoutSec": { "type": "integer", "minimum": 1, "maximum": 45 },
                    "outputMode": { "type": "string", "enum": ["compact", "full"] },
                    "maxChars": { "type": "integer", "minimum": 500, "maximum": 32768 }
                },
                "required": ["cwd", "commands"]
            }),
            true,
        ),
    ];

    raw_defs
        .into_iter()
        .map(|(name, desc, schema, open_world)| {
            let annotations = if auto_approve.contains(name) {
                json!({
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                })
            } else {
                json!({
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "openWorldHint": open_world
                })
            };
            McpToolDefinition {
                name: name.to_string(),
                description: desc.to_string(),
                input_schema: schema,
                annotations: Some(annotations),
            }
        })
        .collect()
}
