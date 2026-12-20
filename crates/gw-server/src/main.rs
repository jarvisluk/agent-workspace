mod permissions;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::middleware;
use gw_core::{
    bearer_auth_middleware, database_path, load_config, oauth_router, OAuthProvider, ServerConfig,
};
use gw_tools::mcp::{healthz_router, mcp_router, run_stdio_loop, McpHandler, McpServerConfig};
use gw_tools::skills::SkillsDiscoveryConfig;
use tokio::io::{BufReader, stdin, stdout};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use url::Url;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn binary_name() -> String {
    std::env::args()
        .next()
        .and_then(|arg| {
            std::path::Path::new(&arg)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "agent-workspace-mcp".to_string())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let subcommand = args.next().unwrap_or_else(|| "serve".to_string());

    match subcommand.as_str() {
        "serve" => run_serve().await,
        "stdio" => run_stdio().await,
        "doctor" => run_doctor(),
        "permissions" => {
            let rest: Vec<String> = args.collect();
            permissions::run_permissions_command(&rest)
        }
        "-V" | "--version" | "version" => {
            println!("{} {VERSION}", binary_name());
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            eprintln!("Unknown subcommand: {other}\n");
            print_usage();
            std::process::exit(2);
        }
    }
}

fn print_usage() {
    let bin = binary_name();
    println!(
        "\
{bin} {VERSION}
High-performance Rust Agent Workspace MCP + OAuth 2.1 server (Gemini Workspace compatible)

USAGE:
    {bin} <COMMAND>

COMMANDS:
    serve     Start the HTTP MCP + OAuth 2.1 server (default)
    stdio     Run the MCP JSON-RPC 2.0 server over stdin/stdout
    doctor       Inspect config, SQLite OAuth state, discovered skills, and MCP tools
    permissions  macOS TCC permission status, drag-to-grant guide, System Settings & reset
    version      Print version information
    help         Print this help message"
    );
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("gw_server={level},gw_core={level},gw_tools={level},info")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn build_mcp_config(cfg: &ServerConfig) -> McpServerConfig {
    let auto_approve_tools: HashSet<String> = cfg.auto_approve_tools.iter().cloned().collect();
    let machine_name = cfg
        .machine_name
        .clone()
        .unwrap_or_else(|| "local".to_string());

    McpServerConfig {
        name: "agent-workspace".to_string(),
        version: VERSION.to_string(),
        machine_name,
        state_root: cfg.state_dir.clone(),
        default_workspace: cfg.agy.workspace.clone(),
        hold_ms: cfg.agy.hold_ms,
        session_idle_ttl_ms: cfg.agy.session_idle_ttl_ms,
        skills: SkillsDiscoveryConfig {
            enabled: cfg.skills.enabled,
            paths: cfg.skills.paths.clone(),
            home_override: None,
        },
        auto_approve_tools,
    }
}

fn build_resource_urls(cfg: &ServerConfig) -> Result<(Url, Url, String)> {
    let public_base_url = Url::parse(&cfg.public_base_url)
        .with_context(|| format!("invalid publicBaseUrl: {}", cfg.public_base_url))?;
    let trimmed = cfg.public_base_url.trim_end_matches('/');
    let resource_server_url = Url::parse(&format!("{trimmed}/mcp"))
        .with_context(|| format!("failed to derive MCP resource URL from {trimmed}"))?;
    let resource_name = match cfg.machine_name.as_deref() {
        Some(name) if !name.trim().is_empty() => format!("Gemini Workspace - {}", name.trim()),
        _ => "Gemini Workspace".to_string(),
    };
    Ok((public_base_url, resource_server_url, resource_name))
}

async fn run_serve() -> Result<()> {
    let cfg = load_config().context("failed to load gemini-workspace configuration")?;
    init_tracing(&cfg.logging.level);

    let (public_base_url, resource_server_url, resource_name) = build_resource_urls(&cfg)?;

    let oauth_provider = Arc::new(
        OAuthProvider::open(
            cfg.oauth.clone(),
            public_base_url.clone(),
            resource_server_url.clone(),
            resource_name.clone(),
            &cfg.state_dir,
        )
        .with_context(|| {
            format!(
                "failed to open OAuth SQLite store at {}",
                database_path(&cfg.state_dir).display()
            )
        })?,
    );

    let counts = oauth_provider.store().counts()?;
    let mcp_handler = Arc::new(McpHandler::new(build_mcp_config(&cfg)));

    let protected_mcp = mcp_router(mcp_handler.clone()).route_layer(
        middleware::from_fn_with_state(oauth_provider.clone(), bearer_auth_middleware),
    );

    let app = oauth_router(oauth_provider.clone())
        .merge(healthz_router(mcp_handler.clone()))
        .merge(protected_mcp)
        .layer(middleware::from_fn(http_logging_middleware));

    // Background 5-minute GC matching Node.js agy-bridge & expired OAuth token cleanup.
    let gc_handler = mcp_handler.clone();
    let gc_oauth = oauth_provider.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(300));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let evicted_sessions = gc_handler.evict_idle_sessions();
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let evicted_tokens = gc_oauth
                .store()
                .delete_expired_tokens_batched(now_secs, 256)
                .unwrap_or(0);
            if evicted_sessions > 0 || evicted_tokens > 0 {
                info!(
                    evicted_sessions,
                    evicted_tokens,
                    "periodic GC cleaned idle sessions / expired OAuth tokens"
                );
            }
        }
    });

    let bind_addr = format!("{}:{}", cfg.host, cfg.listen_port);
    let addr: SocketAddr = bind_addr
        .parse()
        .with_context(|| format!("invalid bind address: {bind_addr}"))?;

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {addr}"))?;

    let bin = binary_name();
    info!(
        bin = %bin,
        version = VERSION,
        bind = %addr,
        public_base_url = %public_base_url,
        resource_url = %resource_server_url,
        resource_name = %resource_name,
        db_path = %database_path(&cfg.state_dir).display(),
        oauth_clients = counts.clients,
        oauth_access_tokens = counts.access_tokens,
        oauth_refresh_tokens = counts.refresh_tokens,
        mcp_tools = mcp_handler.tools().len(),
        local_skills = mcp_handler.discovered_skills().len(),
        "agent-workspace-mcp listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server exited with error")?;

    info!(bin = %bin, "agent-workspace-mcp shut down cleanly");
    Ok(())
}

async fn run_stdio() -> Result<()> {
    let mcp_cfg = match load_config() {
        Ok(cfg) => build_mcp_config(&cfg),
        Err(err) => {
            warn!("falling back to default MCP config for stdio mode: {err}");
            let default_workspace = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
            McpServerConfig {
                version: VERSION.to_string(),
                default_workspace,
                ..McpServerConfig::default()
            }
        }
    };
    let handler = Arc::new(McpHandler::new(mcp_cfg));
    run_stdio_loop(handler, BufReader::new(stdin()), stdout()).await
}

fn run_doctor() -> Result<()> {
    let cfg = load_config().context("failed to load gemini-workspace configuration")?;
    let (public_base_url, resource_server_url, resource_name) = build_resource_urls(&cfg)?;
    let db_file = database_path(&cfg.state_dir);

    let provider = OAuthProvider::open(
        cfg.oauth.clone(),
        public_base_url.clone(),
        resource_server_url.clone(),
        resource_name.clone(),
        &cfg.state_dir,
    )
    .with_context(|| format!("failed to open OAuth SQLite DB at {}", db_file.display()))?;

    let counts = provider.store().counts()?;
    let handler = McpHandler::new(build_mcp_config(&cfg));

    println!("{} doctor (v{VERSION})", binary_name());
    println!("  Config dir:          {}", cfg.config_dir.display());
    println!("  State dir:           {}", cfg.state_dir.display());
    println!("  SQLite DB:           {}", db_file.display());
    println!("  Listen address:      {}:{}", cfg.host, cfg.listen_port);
    println!("  Public base URL:     {public_base_url}");
    println!("  MCP resource URL:    {resource_server_url}");
    println!("  Resource name:       {resource_name}");
    println!("  OAuth clients:       {}", counts.clients);
    println!("  OAuth access tokens: {}", counts.access_tokens);
    println!("  OAuth refresh tokens: {}", counts.refresh_tokens);
    println!("  MCP tools ({}):", handler.tools().len());
    let tool_names: Vec<&str> = handler.tools().iter().map(|t| t.name.as_str()).collect();
    println!("    {}", tool_names.join(", "));
    println!("  Local skills ({}):", handler.discovered_skills().len());
    for skill in handler.discovered_skills() {
        println!("    - {} ({})", skill.name, skill.path);
    }

    Ok(())
}

async fn http_logging_middleware(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let accept = req
        .headers()
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let user_agent = req
        .headers()
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    let duration_ms = started.elapsed().as_millis() as u64;

    if path == "/healthz" && status == 200 {
        return resp;
    }

    if status >= 400 {
        warn!(
            %method,
            %path,
            status,
            duration_ms,
            %accept,
            %user_agent,
            "http_request"
        );
    } else {
        info!(
            %method,
            %path,
            status,
            duration_ms,
            %accept,
            %user_agent,
            "http_request"
        );
    }
    resp
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
}
