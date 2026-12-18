use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use tempfile::TempDir;

use gw_tools::batch_search::execute_batch_search;
use gw_tools::files::{execute_apply_edits, execute_read_file, execute_read_slices};
use gw_tools::mcp::{McpHandler, McpServerConfig};
use gw_tools::skills::SkillsDiscoveryConfig;

fn bench_sync<F: FnMut()>(name: &str, iters: usize, mut f: F) -> (f64, f64) {
    // Warmup
    for _ in 0..3.min(iters) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ms_per_op = elapsed.as_secs_f64() * 1000.0 / iters as f64;
    let ops_per_sec = iters as f64 / elapsed.as_secs_f64();
    println!(
        "{name:<48} | {ms_per_op:>9.4} ms/op | {ops_per_sec:>11.1} ops/s | ({iters} iters)"
    );
    (ms_per_op, ops_per_sec)
}

async fn bench_async<F, Fut>(name: &str, iters: usize, mut f: F) -> (f64, f64)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    for _ in 0..2.min(iters) {
        f().await;
    }
    let start = Instant::now();
    for _ in 0..iters {
        f().await;
    }
    let elapsed = start.elapsed();
    let ms_per_op = elapsed.as_secs_f64() * 1000.0 / iters as f64;
    let ops_per_sec = iters as f64 / elapsed.as_secs_f64();
    println!(
        "{name:<48} | {ms_per_op:>9.4} ms/op | {ops_per_sec:>11.1} ops/s | ({iters} iters)"
    );
    (ms_per_op, ops_per_sec)
}

fn create_synthetic_workspace(root: &Path, num_files: usize) {
    for i in 0..num_files {
        let dir = root.join(format!("pkg_{:02}/src/mod_{:02}", i % 10, (i / 10) % 10));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("handler_{i:04}.rs"));
        let mut content = String::with_capacity(4096);
        content.push_str(&format!("// Module handler_{i:04}\n"));
        for j in 0..60 {
            if i % 50 == 0 && j == 30 {
                content.push_str(&format!(
                    "pub async fn process_needle_token_{i}(input: &str) -> Result<usize, String> {{\n"
                ));
            } else {
                content.push_str(&format!(
                    "pub fn helper_func_{i}_{j}(val: usize) -> usize {{ val.wrapping_add({j}) }}\n"
                ));
            }
        }
        fs::write(&file, content).unwrap();
    }
}

#[tokio::main]
async fn main() {
    println!("=== gw-tools --release Hot-Path Benchmark ===");
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("synth_ws");
    fs::create_dir_all(&ws).unwrap();
    create_synthetic_workspace(&ws, 1_000);

    // Create a 20 MiB text file for read_file slicing benchmark
    let big_file = tmp.path().join("big_20mb.log");
    {
        let line = "2026-12-19T02:00:00Z INFO gw_tools::server request_id=abc123def456 latency_ms=1.23 status=200\n";
        let repeats = (20 * 1024 * 1024) / line.len();
        let mut buf = String::with_capacity(repeats * line.len());
        for _ in 0..repeats {
            buf.push_str(line);
        }
        fs::write(&big_file, buf).unwrap();
    }

    // 1. batch_search on synthetic 1,000-file workspace (literal + regex + glob + fuzzy)
    let bs_args = json!({
        "cwd": ws.to_string_lossy(),
        "queries": [
            { "type": "text", "pattern": "process_needle_token_500" },
            { "type": "regex", "pattern": "pub async fn process_needle_token_\\d+" },
            { "type": "glob", "pattern": "**/handler_05*.rs" },
            { "type": "fuzzy", "pattern": "hndlr500" }
        ]
    });
    bench_async("1. batch_search (1000 files, 4 queries)", 15, || async {
        let out = execute_batch_search(&bs_args).await.unwrap();
        assert!(!out.is_error);
    })
    .await;

    // 1b. Optional batch_search on a real repository pointed to by BENCH_REAL_REPO
    if let Ok(real_repo_env) = std::env::var("BENCH_REAL_REPO") {
        let real_repo = Path::new(&real_repo_env);
        if real_repo.is_dir() {
            let real_args = json!({
                "cwd": real_repo.to_string_lossy(),
                "queries": [
                    { "type": "text", "pattern": "StreamableHTTPServerTransport" },
                    { "type": "regex", "pattern": "export (async )?function execute[A-Za-z]+" },
                    { "type": "glob", "pattern": "src/**/*.ts" },
                    { "type": "fuzzy", "pattern": "cmdrun" }
                ]
            });
            bench_async("1b. batch_search (real repo)", 30, || async {
                let out = execute_batch_search(&real_args).await.unwrap();
                assert!(!out.is_error);
            })
            .await;
        }
    }

    // 2. read_file (lines 1-50 of a 20 MiB file)
    let rf_args = json!({
        "Path": big_file.to_string_lossy(),
        "StartLine": 1,
        "EndLine": 50
    });
    bench_sync("2. read_file (lines 1-50 of 20 MiB file)", 30, || {
        let out = execute_read_file(&rf_args).unwrap();
        assert!(out.text.contains("Showing lines 1-50"));
    });

    // 3. read_slices (30 outlines + 30 lineRanges across workspace)
    let outline_paths: Vec<String> = (0..30)
        .map(|i| format!("pkg_{:02}/src/mod_{:02}/handler_{i:04}.rs", i % 10, (i / 10) % 10))
        .collect();
    let line_ranges: Vec<String> = outline_paths.iter().map(|p| format!("{p}:1-10")).collect();
    let rs_args = json!({
        "cwd": ws.to_string_lossy(),
        "outlines": outline_paths,
        "lineRanges": line_ranges
    });
    bench_sync("3. read_slices (30 outlines + 30 slices)", 50, || {
        let out = execute_read_slices(&rs_args).unwrap();
        assert!(!out.is_error);
    });

    // 4. apply_edits (10-file dryRun atomic validation on 200KB files)
    let edit_ws = tmp.path().join("edit_ws");
    fs::create_dir_all(&edit_ws).unwrap();
    let mut edits_json = Vec::new();
    for i in 0..10 {
        let p = edit_ws.join(format!("big_{i}.rs"));
        let mut s = String::with_capacity(200_000);
        for ln in 0..3000 {
            if ln == 1500 {
                s.push_str(&format!("const TARGET_VALUE_{i}: usize = 42;\n"));
            } else {
                s.push_str("let padding_line_for_benchmark_test = 1234567890usize;\n");
            }
        }
        fs::write(&p, s).unwrap();
        edits_json.push(json!({
            "path": format!("big_{i}.rs"),
            "hunks": [{
                "target": format!("const TARGET_VALUE_{i}: usize = 42;"),
                "replacement": format!("const TARGET_VALUE_{i}: usize = 99;"),
                "startLine": 1495,
                "endLine": 1510
            }]
        }));
    }
    let ae_args = json!({
        "cwd": edit_ws.to_string_lossy(),
        "edits": edits_json,
        "dryRun": true
    });
    bench_async("4. apply_edits (10 x 180KB files, dryRun)", 50, || async {
        let out = execute_apply_edits(&ae_args).await.unwrap();
        assert!(!out.is_error);
    })
    .await;

    // 5. MCP JSON-RPC tools/list (serialized response round-trip)
    let handler = Arc::new(McpHandler::new(McpServerConfig {
        state_root: tmp.path().join("state"),
        default_workspace: ws.clone(),
        skills: SkillsDiscoveryConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    }));
    let list_req_bytes = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    bench_async("5. mcp tools/list (handle_jsonrpc_bytes)", 50_000, || async {
        let (resp, _) = handler
            .handle_jsonrpc_bytes(Some("bench"), list_req_bytes)
            .await;
        let bytes = resp.unwrap();
        assert!(bytes.len() > 100);
    })
    .await;
}
