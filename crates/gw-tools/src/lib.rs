//! `gw-tools`: Deterministic local file, search, command execution, skills scanner,
//! and lightweight MCP JSON-RPC 2.0 handler (stdio + HTTP) for `gemini-workspace-rs`.

pub mod batch_search;
pub mod cache;
pub mod command;
pub mod files;
pub mod mcp;
pub mod path_utils;
pub mod skills;
