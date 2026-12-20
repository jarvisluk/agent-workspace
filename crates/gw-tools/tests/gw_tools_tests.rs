use std::fs;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use gw_tools::batch_search::execute_batch_search;
use gw_tools::command::{execute_run_checks, CommandManager};
use gw_tools::files::{
    execute_apply_edits, execute_edit_file, execute_quick_outline, execute_read_file,
    execute_read_slices, execute_write_file,
};
use gw_tools::mcp::{http_router, run_stdio_loop, McpHandler, McpServerConfig, MCP_SESSION_HEADER};
use gw_tools::skills::{
    discover_local_skills, format_skills_for_instructions, SkillsDiscoveryConfig,
};

// ---------------------------------------------------------------------------
// 1. batch_search tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_batch_search_parallel_text_regex_glob_fuzzy_and_git_validation() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::create_dir_all(root.join("src/auth")).unwrap();
    fs::write(
        root.join("src/auth/token_store.rs"),
        "pub struct TokenStore {\n    pub secret: String,\n}\n\npub fn refresh_token() -> bool {\n    true\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main.rs"),
        "fn main() {\n    println!(\"Hello Gemini Workspace\");\n}\n",
    )
    .unwrap();
    fs::write(root.join("README.md"), "# Gemini Workspace\n\nFast local tools.\n").unwrap();

    let args = json!({
        "cwd": root.to_string_lossy(),
        "queries": [
            { "type": "text", "pattern": "TokenStore", "outputMode": "content" },
            { "type": "text", "pattern": "gemini workspace", "caseSensitive": false, "outputMode": "files_with_matches" },
            { "type": "regex", "pattern": "pub fn [a-z_]+\\(", "fileType": "rust", "outputMode": "count" },
            { "type": "glob", "pattern": "**/*.rs", "sortBy": "path" },
            { "type": "fuzzy", "pattern": "toksto" },
            { "type": "git", "pattern": "push --force" }
        ]
    });

    let res = execute_batch_search(&args).await.unwrap();
    assert!(!res.is_error);
    let text = res.text;

    assert!(text.contains("## Query 1 [text] TokenStore"));
    assert!(text.contains("src/auth/token_store.rs:1: pub struct TokenStore"));
    assert!(text.contains("## Query 2 [text] gemini workspace"));
    assert!(text.contains("README.md"));
    assert!(text.contains("src/main.rs"));
    assert!(text.contains("## Query 3 [regex]"));
    assert!(text.contains("src/auth/token_store.rs:1"));
    assert!(text.contains("## Query 4 [glob] **/*.rs"));
    assert!(text.contains("src/auth/token_store.rs"));
    assert!(text.contains("src/main.rs"));
    assert!(text.contains("## Query 5 [fuzzy] toksto"));
    assert!(text.contains("src/auth/token_store.rs"));
    assert!(text.contains("Disallowed git subcommand"));
}

// ---------------------------------------------------------------------------
// 2. files: read_file, write_file, edit_file, apply_edits, read_slices
// ---------------------------------------------------------------------------

#[test]
fn test_read_file_slicing_and_byte_cap() {
    let tmp = TempDir::new().unwrap();
    let file_path = tmp.path().join("sample.txt");

    // 10 lines without trailing newline
    let lines: Vec<String> = (1..=10).map(|i| format!("line-{i}")).collect();
    fs::write(&file_path, lines.join("\n")).unwrap();

    let out = execute_read_file(&json!({
        "Path": file_path.to_string_lossy(),
        "StartLine": 3,
        "EndLine": 5
    }))
    .unwrap();
    assert!(out.text.starts_with("Showing lines 3-5 of 10\n"));
    assert!(out.text.contains("3: line-3\n4: line-4\n5: line-5"));
    assert!(!out.text.contains("(no newline at end of file)"));

    // Reading to the end notes missing trailing newline
    let tail = execute_read_file(&json!({
        "Path": file_path.to_string_lossy(),
        "StartLine": 9
    }))
    .unwrap();
    assert!(tail.text.contains("(no newline at end of file)"));

    // Byte cap test (> 46,080 bytes in 10 lines)
    let big_path = tmp.path().join("big.txt");
    let big_line = "x".repeat(10_000);
    let big_content = (0..6).map(|_| big_line.as_str()).collect::<Vec<_>>().join("\n") + "\n";
    fs::write(&big_path, big_content).unwrap();

    let part1 = execute_read_file(&json!({
        "Path": big_path.to_string_lossy(),
        "StartLine": 1,
        "EndLine": 6
    }))
    .unwrap();
    assert!(part1.text.contains("truncated at the 46080-byte limit"));
    assert!(part1.text.contains("ByteOffset=46080"));

    let part2 = execute_read_file(&json!({
        "Path": big_path.to_string_lossy(),
        "StartLine": 1,
        "EndLine": 6,
        "ByteOffset": 46080
    }))
    .unwrap();
    assert!(part2.text.contains("Showing bytes 46080-"));
    assert!(!part2.text.contains("truncated at the 46080-byte limit"));
}

#[test]
fn test_write_file_and_edit_file_semantics() {
    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("nested/doc.txt");

    // Create new file
    let w1 = execute_write_file(&json!({
        "Path": p.to_string_lossy(),
        "Content": "alpha\nbeta\ngamma\n"
    }))
    .unwrap();
    assert_eq!(w1.text, "Created file.");

    // Fail without Overwrite/Append
    let err = execute_write_file(&json!({
        "Path": p.to_string_lossy(),
        "Content": "new"
    }))
    .unwrap_err();
    assert!(err.contains("already exists"));

    // Append
    execute_write_file(&json!({
        "Path": p.to_string_lossy(),
        "Content": "delta\n",
        "Append": true
    }))
    .unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "alpha\nbeta\ngamma\ndelta\n");

    // Multi-edit atomic success
    let e1 = execute_edit_file(&json!({
        "Path": p.to_string_lossy(),
        "Edits": [
            { "Target": "alpha", "Replacement": "ALPHA" },
            { "Target": "gamma", "Replacement": "GAMMA" }
        ]
    }))
    .unwrap();
    assert!(e1.text.contains("Applied 2 edits"));
    assert_eq!(fs::read_to_string(&p).unwrap(), "ALPHA\nbeta\nGAMMA\ndelta\n");

    // Atomic failure when one edit doesn't match (no partial writes)
    let e_err = execute_edit_file(&json!({
        "Path": p.to_string_lossy(),
        "Edits": [
            { "Target": "ALPHA", "Replacement": "should_not_apply" },
            { "Target": "nonexistent", "Replacement": "x" }
        ]
    }))
    .unwrap_err();
    assert!(e_err.contains("no edits were applied"));
    assert_eq!(fs::read_to_string(&p).unwrap(), "ALPHA\nbeta\nGAMMA\ndelta\n");
}

#[tokio::test]
async fn test_apply_edits_atomic_and_read_slices() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let f1 = root.join("a.rs");
    fs::write(
        &f1,
        "pub fn greet() -> &'static str {\n    \"hello\"\n}\n\npub fn bye() -> &'static str {\n    \"hello\"\n}\n",
    )
    .unwrap();

    // Ambiguous without startLine/endLine or replaceAll -> atomic rejection
    let fail = execute_apply_edits(&json!({
        "cwd": root.to_string_lossy(),
        "edits": [
            {
                "path": "a.rs",
                "hunks": [{ "target": "\"hello\"", "replacement": "\"hi\"" }]
            },
            {
                "path": "b.rs",
                "create": "pub fn created() {}\n"
            }
        ]
    }))
    .await
    .unwrap();
    assert!(fail.is_error);
    assert!(!root.join("b.rs").exists());

    // Scoped line window + file creation + verify command
    let ok = execute_apply_edits(&json!({
        "cwd": root.to_string_lossy(),
        "edits": [
            {
                "path": "a.rs",
                "hunks": [{
                    "target": "\"hello\"",
                    "replacement": "\"hi\"",
                    "startLine": 1,
                    "endLine": 3
                }]
            },
            {
                "path": "b.rs",
                "create": "pub fn created() {}\n"
            }
        ],
        "verify": "echo verified-ok"
    }))
    .await
    .unwrap();
    assert!(!ok.is_error, "unexpected error: {}", ok.text);
    assert!(ok.text.contains("Verify (`echo verified-ok`): PASSED"));
    assert!(fs::read_to_string(&f1).unwrap().contains("\"hi\""));
    assert!(fs::read_to_string(&f1).unwrap().contains("\"hello\""));
    assert!(root.join("b.rs").exists());

    // read_slices & quick_outline
    let slices = execute_read_slices(&json!({
        "cwd": root.to_string_lossy(),
        "outlines": ["a.rs"],
        "lineRanges": ["a.rs:1-3"]
    }))
    .unwrap();
    assert!(slices.text.contains("pub fn greet"));
    assert!(slices.text.contains("2:     \"hi\""));

    let outline = execute_quick_outline(&json!({
        "cwd": root.to_string_lossy(),
        "paths": ["a.rs"]
    }))
    .unwrap();
    assert!(outline.text.contains("L1: pub fn greet"));
    assert!(outline.text.contains("L5: pub fn bye"));
}

// ---------------------------------------------------------------------------
// 3. command: run_command (fast + timeout->background TaskId) & manage_task
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_run_command_fast_and_background_lifecycle() {
    let tmp = TempDir::new().unwrap();
    // Use a short hold_ms (600ms) so background transition tests run quickly
    let mgr = CommandManager::new(tmp.path().join("state"), tmp.path().to_path_buf(), 600);
    let sid = "test-session";

    // Fast synchronous command with non-zero exit code & ANSI stripping
    let fast = mgr
        .execute_run_command(
            sid,
            &json!({
                "CommandLine": "printf '\\033[32mhello-stdout\\033[0m\\n'; echo hello-stderr >&2; exit 7",
                "toolSummary": "Fast exit test",
                "WaitMsBeforeAsync": 5000
            }),
        )
        .await
        .unwrap();
    assert!(fast.text.contains("Command exited with code 7."));
    assert!(fast.text.contains("hello-stdout"));
    assert!(fast.text.contains("hello-stderr"));
    assert!(!fast.text.contains("\x1b[32m"));

    // Slow command exceeding hold_ms transitions to background and returns TaskId
    let bg = mgr
        .execute_run_command(
            sid,
            &json!({
                "CommandLine": "echo bg-start; sleep 1.1; echo bg-done",
                "toolSummary": "Background sleep test",
                "WaitMsBeforeAsync": 500
            }),
        )
        .await
        .unwrap();
    assert!(bg.text.contains("Tool is running as a background task with task id: "));
    let task_id = bg
        .text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("Tool is running as a background task with task id: ")
        .unwrap()
        .to_string();

    // `list` shows the running task
    let (listed, _) = mgr
        .execute_manage_task(sid, &json!({ "Action": "list" }))
        .await
        .unwrap();
    assert!(listed.text.contains(&task_id));

    // `status` holds and delivers completion result with exit code 0
    let (st1, _) = mgr
        .execute_manage_task(sid, &json!({ "Action": "status", "TaskId": task_id }))
        .await
        .unwrap();
    let final_status_text = if st1.text.contains("finished with result") {
        st1.text
    } else {
        let (st2, _) = mgr
            .execute_manage_task(sid, &json!({ "Action": "status", "TaskId": task_id }))
            .await
            .unwrap();
        st2.text
    };
    assert!(
        final_status_text.contains("Command exited with code 0.")
            && final_status_text.contains("bg-done"),
        "unexpected status text: {final_status_text}"
    );

    // Interactive send_input + kill test
    let interactive = mgr
        .execute_run_command(
            sid,
            &json!({
                "CommandLine": "while IFS= read -r line; do echo \"GOT:$line\"; done",
                "toolSummary": "Interactive stdin test",
                "WaitMsBeforeAsync": 500,
                "IsDaemon": true
            }),
        )
        .await
        .unwrap();
    let int_task_id = interactive
        .text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("Tool is running as a background task with task id: ")
        .unwrap()
        .to_string();

    let (sent, _) = mgr
        .execute_manage_task(
            sid,
            &json!({
                "Action": "send_input",
                "TaskId": int_task_id,
                "Input": "ping123\n"
            }),
        )
        .await
        .unwrap();
    assert!(sent.text.contains("Input sent to task"));

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let (killed, _) = mgr
        .execute_manage_task(sid, &json!({ "Action": "kill", "TaskId": int_task_id }))
        .await
        .unwrap();
    assert!(killed.text.contains("cancelled."));

    // run_checks concurrent execution
    let checks = execute_run_checks(&json!({
        "cwd": tmp.path().to_string_lossy(),
        "commands": [
            { "name": "ok-1", "command": "echo pass1" },
            { "name": "ok-2", "command": "echo pass2" }
        ],
        "outputMode": "full"
    }))
    .await
    .unwrap();
    assert!(!checks.is_error);
    assert!(checks.text.contains("[PASS] ok-1"));
    assert!(checks.text.contains("pass2"));
}

// ---------------------------------------------------------------------------
// 4. skills scanner tests
// ---------------------------------------------------------------------------

#[test]
fn test_skills_scanner_frontmatter_and_dedup() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path();

    // Create skills in ~/.agents/skills, ~/.claude/skills, ~/.codex/skills, ~/.gemini-workspace/skills
    let agents_skill = fake_home.join(".agents/skills/rust-audit");
    fs::create_dir_all(&agents_skill).unwrap();
    fs::write(
        agents_skill.join("SKILL.md"),
        "---\nname: rust-audit\ndescription: >\n  Audits Rust crates for\n  safety and ergonomics.\n---\n# Rust Audit\nBody.\n",
    )
    .unwrap();

    // Duplicate name in ~/.claude/skills should be ignored in favor of earlier root
    let claude_dup = fake_home.join(".claude/skills/rust-audit");
    fs::create_dir_all(&claude_dup).unwrap();
    fs::write(
        claude_dup.join("SKILL.md"),
        "---\nname: rust-audit\ndescription: Duplicate should be skipped\n---\n",
    )
    .unwrap();

    let codex_skill = fake_home.join(".codex/skills/deploy-helper");
    fs::create_dir_all(&codex_skill).unwrap();
    fs::write(
        codex_skill.join("SKILL.md"),
        "# Deploy Helper\nAutomates blue-green deployments.\n",
    )
    .unwrap();

    let gw_skill = fake_home.join(".gemini-workspace/skills/custom-gw");
    fs::create_dir_all(&gw_skill).unwrap();
    fs::write(
        gw_skill.join("SKILL.md"),
        "---\nname: \"custom-gw\"\ndescription: 'Workspace custom skill'\n---\n",
    )
    .unwrap();

    let cfg = SkillsDiscoveryConfig {
        enabled: true,
        paths: Vec::new(),
        home_override: Some(fake_home.to_path_buf()),
    };

    let skills = discover_local_skills(&cfg);
    assert_eq!(skills.len(), 3);
    assert_eq!(skills[0].name, "rust-audit");
    assert_eq!(
        skills[0].description,
        "Audits Rust crates for safety and ergonomics."
    );
    assert_eq!(skills[1].name, "deploy-helper");
    assert_eq!(skills[1].description, "Automates blue-green deployments.");
    assert_eq!(skills[2].name, "custom-gw");
    assert_eq!(skills[2].description, "Workspace custom skill");

    let formatted = format_skills_for_instructions(&skills);
    assert!(formatted.contains("Available local skills"));
    assert!(formatted.contains("- rust-audit ("));
    assert!(formatted.contains("- deploy-helper ("));
    assert!(formatted.contains("- custom-gw ("));
}

// ---------------------------------------------------------------------------
// 5. MCP JSON-RPC 2.0 round-trip tests (stdio + HTTP router)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_mcp_stdio_round_trip() {
    let tmp = TempDir::new().unwrap();
    let cfg = McpServerConfig {
        name: "gemini-workspace-test".to_string(),
        state_root: tmp.path().join("state"),
        default_workspace: tmp.path().to_path_buf(),
        hold_ms: 1_000,
        skills: SkillsDiscoveryConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let handler = Arc::new(McpHandler::new(cfg));

    let target_file = tmp.path().join("hello.txt");
    let input_messages = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "0.1" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "Path": target_file.to_string_lossy(),
                    "Content": "mcp-stdio-ok\n"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {
                    "Path": target_file.to_string_lossy()
                }
            }
        }),
    ];

    let input_buf = input_messages
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    let reader = tokio::io::BufReader::new(input_buf.as_bytes());
    let mut output_buf: Vec<u8> = Vec::new();
    run_stdio_loop(handler, reader, &mut output_buf)
        .await
        .unwrap();

    let out_str = String::from_utf8(output_buf).unwrap();
    let responses: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // 4 responses (notification produces no response)
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "gemini-workspace-test"
    );

    assert_eq!(responses[1]["id"], 2);
    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"read_file"));
    assert!(names.contains(&"batch_search"));
    assert!(names.contains(&"run_command"));
    assert!(names.contains(&"manage_task"));
    assert!(names.contains(&"apply_edits"));

    assert_eq!(responses[2]["id"], 3);
    assert_eq!(
        responses[2]["result"]["content"][0]["text"],
        "Created file."
    );

    assert_eq!(responses[3]["id"], 4);
    assert!(responses[3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("1: mcp-stdio-ok"));
}

#[tokio::test]
async fn test_mcp_http_router_round_trip_and_soft_session() {
    let tmp = TempDir::new().unwrap();
    let cfg = McpServerConfig {
        name: "gemini-workspace-http".to_string(),
        state_root: tmp.path().join("state"),
        default_workspace: tmp.path().to_path_buf(),
        hold_ms: 1_000,
        skills: SkillsDiscoveryConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let handler = Arc::new(McpHandler::new(cfg));
    let app = http_router(handler);

    // 1. GET /healthz
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // 2. GET /mcp -> 405 Method Not Allowed
    let get_mcp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_mcp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 3. POST /mcp initialize -> mints soft Mcp-Session-Id
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    }))
    .unwrap();
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .body(Body::from(init_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get(MCP_SESSION_HEADER)
        .expect("Mcp-Session-Id header must be minted on initialize")
        .to_str()
        .unwrap()
        .to_string();
    assert!(!session_id.is_empty());

    // 4. POST /mcp tools/call using minted session id
    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "run_command",
            "arguments": {
                "CommandLine": "echo http-mcp-ok",
                "toolSummary": "HTTP MCP echo",
                "WaitMsBeforeAsync": 5000
            }
        }
    }))
    .unwrap();
    let call_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .header(MCP_SESSION_HEADER, &session_id)
                .body(Body::from(call_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(call_resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(call_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_json: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(body_json["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("http-mcp-ok"));

    // 5. DELETE /mcp drops session cleanly
    let del_resp = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/mcp")
                .header(MCP_SESSION_HEADER, &session_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_cache_invalidation_on_mutations() {
    let tmp = TempDir::new().unwrap();
    let file_path = tmp.path().join("mutable.rs");
    let mut initial = String::new();
    for i in 1..=600 {
        initial.push_str(&format!("pub fn line_{i}() -> usize {{ {i} }}\n"));
    }
    fs::write(&file_path, &initial).unwrap();

    // Prime FileLineIndex + WorkspaceCache
    let r1 = execute_read_file(&json!({
        "Path": file_path.to_string_lossy(),
        "StartLine": 1,
        "EndLine": 5
    }))
    .unwrap();
    assert!(r1.text.contains("pub fn line_1() -> usize { 1 }"));

    let s1 = execute_batch_search(&json!({
        "cwd": tmp.path().to_string_lossy(),
        "queries": [
            { "id": "q1", "type": "text", "pattern": "line_1()" }
        ]
    }))
    .await
    .unwrap();
    assert!(s1.text.contains("mutable.rs:1:"));

    // Mutate via edit_file -> caches must immediately reflect new content
    let e = execute_edit_file(&json!({
        "Path": file_path.to_string_lossy(),
        "Target": "pub fn line_1() -> usize { 1 }",
        "Replacement": "pub fn mutated_first() -> usize { 999 }"
    }))
    .unwrap();
    assert!(!e.is_error);

    let r2 = execute_read_file(&json!({
        "Path": file_path.to_string_lossy(),
        "StartLine": 1,
        "EndLine": 5
    }))
    .unwrap();
    assert!(r2.text.contains("pub fn mutated_first() -> usize { 999 }"));

    let s2 = execute_batch_search(&json!({
        "cwd": tmp.path().to_string_lossy(),
        "queries": [
            { "id": "q1", "type": "text", "pattern": "mutated_first" },
            { "id": "q2", "type": "text", "pattern": "line_1()" }
        ]
    }))
    .await
    .unwrap();
    assert!(s2.text.contains("mutated_first"));
    assert!(!s2.text.contains("mutable.rs:1: pub fn line_1()"));

    // Mutate via apply_edits -> caches must immediately reflect new content
    let ae = execute_apply_edits(&json!({
        "cwd": tmp.path().to_string_lossy(),
        "edits": [{
            "path": "mutable.rs",
            "hunks": [{
                "target": "pub fn mutated_first() -> usize { 999 }",
                "replacement": "pub fn applied_first() -> usize { 777 }"
            }]
        }]
    }))
    .await
    .unwrap();
    assert!(!ae.is_error, "apply_edits failed: {}", ae.text);

    let r3 = execute_read_file(&json!({
        "Path": file_path.to_string_lossy(),
        "StartLine": 1,
        "EndLine": 5
    }))
    .unwrap();
    assert!(r3.text.contains("pub fn applied_first() -> usize { 777 }"));
}

#[tokio::test]
async fn run_checks_timeout_returns_promptly_and_cleans_up() {
    let tmp = tempfile::tempdir().unwrap();
    let res = execute_run_checks(&json!({
        "cwd": tmp.path().to_string_lossy(),
        "commands": [
            { "name": "slow", "command": "sleep 30", "timeoutSec": 1 }
        ],
        "concurrency": 1,
        "timeoutSec": 1
    }))
    .await
    .unwrap();
    assert!(res.is_error);
    assert!(res.text.contains("[TIMEOUT] slow"));
}

#[tokio::test]
async fn run_command_does_not_hang_on_grandchild_holding_pipes() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = CommandManager::new(tmp.path().join("state"), tmp.path().to_path_buf(), 5000);
    let started = std::time::Instant::now();
    let res = mgr
        .execute_run_command(
            "sess-grandchild",
            &json!({
                "CommandLine": "(sleep 10 &) && echo parent_done",
                "toolSummary": "grandchild pipe test",
                "WaitMsBeforeAsync": 5000
            }),
        )
        .await
        .unwrap();
    assert!(!res.is_error, "unexpected error: {}", res.text);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(6),
        "run_command hung waiting on grandchild pipe: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn http_mcp_post_supports_sse_and_preserves_200_on_output_containing_minus_32700() {
    let tmp = TempDir::new().unwrap();
    let cfg = McpServerConfig {
        name: "gemini-workspace-http-sse".to_string(),
        state_root: tmp.path().join("state"),
        default_workspace: tmp.path().to_path_buf(),
        hold_ms: 1_000,
        skills: SkillsDiscoveryConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let handler = Arc::new(McpHandler::new(cfg));
    let app = http_router(handler);

    // 1. POST /mcp initialize with Accept: application/json, text/event-stream -> SSE response
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    }))
    .unwrap();
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .body(Body::from(init_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let ct = init_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/event-stream"), "got content-type: {ct}");
    let session_id = init_resp
        .headers()
        .get(MCP_SESSION_HEADER)
        .expect("Mcp-Session-Id header must be present on SSE initialize")
        .to_str()
        .unwrap()
        .to_string();
    let init_text = String::from_utf8(
        axum::body::to_bytes(init_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(init_text.contains("event: message"), "body: {init_text}");
    let data_line = init_text
        .lines()
        .find(|l| l.starts_with("data:"))
        .expect("SSE data line");
    let parsed_init: Value =
        serde_json::from_str(data_line.trim_start_matches("data:").trim()).unwrap();
    assert_eq!(parsed_init["id"], 1);
    assert!(parsed_init["result"]["serverInfo"]["name"].is_string());

    // 2. POST /mcp tools/call outputting "-32700" -> 200 OK over SSE (not 400!)
    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "run_command",
            "arguments": {
                "CommandLine": "echo err:-32700-ok",
                "toolSummary": "Echo -32700 test",
                "WaitMsBeforeAsync": 5000
            }
        }
    }))
    .unwrap();
    let call_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header(MCP_SESSION_HEADER, &session_id)
                .body(Body::from(call_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(call_resp.status(), StatusCode::OK);
    let call_ct = call_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(call_ct.starts_with("text/event-stream"), "got: {call_ct}");
    let call_text = String::from_utf8(
        axum::body::to_bytes(call_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let call_data = call_text
        .lines()
        .find(|l| l.starts_with("data:"))
        .expect("SSE data line for tools/call");
    let parsed_call: Value =
        serde_json::from_str(call_data.trim_start_matches("data:").trim()).unwrap();
    assert!(parsed_call["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("err:-32700-ok"));
}
