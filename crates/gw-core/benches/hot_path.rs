use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{header, HeaderMap, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use gw_core::{
    canonical_scopes, default_allowed_redirect_hosts, extract_bearer_token, hash_token,
    safe_equals, strip_jsonc, verify_pkce_s256, AuthInfo, ClientRegistrationRequest, OAuthConfig,
    OAuthProvider, PersistedAccessTokenRecord, PersistedRefreshTokenRecord, PersistedTokenPair,
    SqliteOAuthStore, DEFAULT_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_REFRESH_TOKEN_GRACE_SECONDS,
    DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use url::Url;

/// Measure exact thread CPU time in nanoseconds (`CLOCK_THREAD_CPUTIME_ID` on macOS/Linux)
/// so benchmark comparisons are immune to background build load preemption.
#[cfg(unix)]
fn thread_cpu_ns() -> u64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    extern "C" {
        fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    }
    #[cfg(target_os = "macos")]
    const CLOCK_THREAD_CPUTIME_ID: i32 = 16;
    #[cfg(not(target_os = "macos"))]
    const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

#[cfg(not(unix))]
fn thread_cpu_ns() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64
}

fn measure_ns<F: FnMut()>(iters: u64, mut f: F) -> f64 {
    for _ in 0..(iters / 20).max(10) {
        f();
    }
    let start = thread_cpu_ns();
    for _ in 0..iters {
        f();
    }
    let elapsed = thread_cpu_ns().saturating_sub(start);
    elapsed as f64 / iters as f64
}

fn report_ab(name: &str, baseline_ns: f64, opt_ns: f64) {
    let speedup = baseline_ns / opt_ns.max(0.01);
    let base_ops = 1_000_000_000.0 / baseline_ns.max(0.01);
    let opt_ops = 1_000_000_000.0 / opt_ns.max(0.01);
    println!(
        "{name:<40} {baseline_ns:>8.1} ns -> {opt_ns:>8.1} ns  ({speedup:>6.2}x)  [{base_ops:>10.0} -> {opt_ops:>11.0} ops/s]"
    );
}

// --- Baseline (initial Rust v1) reference implementations for exact same-process A/B ---

fn baseline_canonical_scopes(scopes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let mapped = if scope == "devspace" {
            "gemini-workspace".to_string()
        } else {
            scope.clone()
        };
        if seen.insert(mapped.clone()) {
            out.push(mapped);
        }
    }
    out
}

fn baseline_strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut no_comments = String::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < len {
        let ch = bytes[i];
        if in_string {
            let s = &input[i..];
            let c = s.chars().next().unwrap();
            no_comments.push(c);
            i += c.len_utf8();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = if i + 1 < len { i + 2 } else { len };
            continue;
        }
        let s = &input[i..];
        let c = s.chars().next().unwrap();
        no_comments.push(c);
        i += c.len_utf8();
    }

    let bytes2 = no_comments.as_bytes();
    let len2 = bytes2.len();
    let mut out = String::with_capacity(len2);
    let mut j = 0;
    in_string = false;
    escaped = false;
    while j < len2 {
        let s = &no_comments[j..];
        let c = s.chars().next().unwrap();
        if in_string {
            out.push(c);
            j += c.len_utf8();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push('"');
            j += 1;
            continue;
        }
        if c == ',' {
            let mut lookahead = j + 1;
            while lookahead < len2 && bytes2[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            if lookahead < len2 && (bytes2[lookahead] == b'}' || bytes2[lookahead] == b']') {
                j += 1;
                continue;
            }
        }
        out.push(c);
        j += c.len_utf8();
    }
    out
}

fn baseline_extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

fn baseline_verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    if code_verifier.is_empty() || code_challenge.is_empty() {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let b64 = URL_SAFE_NO_PAD.encode(digest);
    safe_equals(&b64, code_challenge)
}

fn main() {
    let dir = tempdir().unwrap();
    let cfg = OAuthConfig {
        owner_token: "bench-owner-secret-token-123456".to_string(),
        access_token_ttl_seconds: DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
        refresh_token_ttl_seconds: DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
        refresh_token_grace_seconds: DEFAULT_REFRESH_TOKEN_GRACE_SECONDS,
        scopes: vec!["gemini-workspace".to_string()],
        allowed_resource_urls: vec![],
        allowed_redirect_hosts: default_allowed_redirect_hosts(),
    };
    let base = Url::parse("http://127.0.0.1:7676").unwrap();
    let resource = Url::parse("http://127.0.0.1:7676/mcp").unwrap();
    let provider =
        OAuthProvider::open(cfg, base, resource, "Gemini workspace - bench", dir.path()).unwrap();

    let client = provider
        .register_client(ClientRegistrationRequest {
            redirect_uris: vec!["https://gemini.google.com/oauth/callback".into()],
            client_name: Some("Bench Client".into()),
            ..Default::default()
        })
        .unwrap();

    let token = "bench-access-token-0123456789abcdef0123456789abcdef";
    let token_hash = hash_token(token);
    let far_future = 4_000_000_000i64;
    let rec = PersistedAccessTokenRecord {
        client_id: client.client_id.clone(),
        scopes: vec!["gemini-workspace".into()],
        expires_at: far_future,
        resource: Some("http://127.0.0.1:7676/mcp".into()),
    };
    provider.store().save_access_token(&token_hash, &rec).unwrap();

    // Populate optimized cache
    let _ = provider.verify_access_token_cached(token).unwrap();

    // Populate baseline v1 RwLock<HashMap<String, (PersistedAccessTokenRecord, i64)>> cache
    let baseline_cache: RwLock<HashMap<String, (PersistedAccessTokenRecord, i64)>> =
        RwLock::new(HashMap::new());
    let now_ms_init = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    baseline_cache
        .write()
        .unwrap()
        .insert(token_hash.clone(), (rec.clone(), now_ms_init));

    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = hash_token(verifier);

    let scopes_single = vec!["gemini-workspace".to_string()];
    let scopes_multi = vec![
        "devspace".to_string(),
        "gemini-workspace".to_string(),
        "read".to_string(),
        "write".to_string(),
    ];

    let sample_jsonc = r#"{
        // Top-level config comment
        "$schema": "https://raw.githubusercontent.com/Waishnav/devspace/main/schema/v1/devspace.schema.json",
        "configVersion": 1,
        "server": {
            "host": "127.0.0.1", /* loopback */
            "port": 7676,
            "publicBaseUrl": "https://example.com//path",
            "allowedHosts": ["localhost", "127.0.0.1",],
        },
        "oauth": {
            "accessTokenTtlSeconds": 3600,
            "refreshTokenTtlSeconds": 2592000,
            "refreshTokenGraceSeconds": 300,
            "scopes": ["gemini-workspace",],
        },
    }"#;

    println!("=== gw-core A/B benchmarks (release, CLOCK_THREAD_CPUTIME_ID) ===");

    let b_verify = measure_ns(200_000, || {
        let h = URL_SAFE_NO_PAD.encode(Sha256::digest(black_box(token).as_bytes()));
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let now_sec = now_ms / 1000;
        let cached = baseline_cache.read().unwrap().get(&h).cloned().unwrap();
        assert!(now_ms - cached.1 < 30_000 && cached.0.expires_at >= now_sec);
        let info = AuthInfo {
            token: token.to_string(),
            client_id: cached.0.client_id,
            scopes: baseline_canonical_scopes(&cached.0.scopes),
            expires_at: cached.0.expires_at,
            resource: cached.0.resource.as_deref().and_then(|r| Url::parse(r).ok()),
        };
        black_box(info);
    });
    let o_verify_arc = measure_ns(1_000_000, || {
        let info = provider
            .verify_access_token_cached(black_box(token))
            .unwrap();
        black_box(info);
    });
    let o_verify_owned = measure_ns(500_000, || {
        let info = provider.verify_access_token(black_box(token)).unwrap();
        black_box(info);
    });
    report_ab("verify_access_token_cached (Arc)", b_verify, o_verify_arc);
    report_ab("verify_access_token (owned)", b_verify, o_verify_owned);

    let b_bearer = measure_ns(2_000_000, || {
        black_box(baseline_extract_bearer_token(black_box(&headers)));
    });
    let o_bearer = measure_ns(2_000_000, || {
        black_box(extract_bearer_token(black_box(&headers)));
    });
    report_ab("extract_bearer_token", b_bearer, o_bearer);

    let b_pkce = measure_ns(500_000, || {
        black_box(baseline_verify_pkce_s256(
            black_box(verifier),
            black_box(&challenge),
        ));
    });
    let o_pkce = measure_ns(500_000, || {
        black_box(verify_pkce_s256(black_box(verifier), black_box(&challenge)));
    });
    report_ab("verify_pkce_s256", b_pkce, o_pkce);

    let b_scope1 = measure_ns(500_000, || {
        black_box(baseline_canonical_scopes(black_box(&scopes_single)));
    });
    let o_scope1 = measure_ns(1_000_000, || {
        black_box(canonical_scopes(black_box(&scopes_single)));
    });
    report_ab("canonical_scopes (1 scope)", b_scope1, o_scope1);

    let b_scope4 = measure_ns(500_000, || {
        black_box(baseline_canonical_scopes(black_box(&scopes_multi)));
    });
    let o_scope4 = measure_ns(1_000_000, || {
        black_box(canonical_scopes(black_box(&scopes_multi)));
    });
    report_ab("canonical_scopes (4 scopes)", b_scope4, o_scope4);

    let b_jsonc = measure_ns(100_000, || {
        black_box(baseline_strip_jsonc(black_box(sample_jsonc)));
    });
    let o_jsonc = measure_ns(500_000, || {
        black_box(strip_jsonc(black_box(sample_jsonc)));
    });
    report_ab("strip_jsonc (typical config)", b_jsonc, o_jsonc);

    // SQLite standalone reads & rotations (with prepare_cached + WAL mmap/cache_size)
    let o_sqlite_get = measure_ns(100_000, || {
        let r = provider
            .store()
            .get_access_token(black_box(&token_hash))
            .unwrap();
        black_box(r);
    });
    println!(
        "{:<40} {:>8.1} ns/op  ({:>10.0} ops/s) [prepare_cached + WAL mmap]",
        "sqlite get_access_token (WAL)",
        o_sqlite_get,
        1_000_000_000.0 / o_sqlite_get
    );

    let rot_dir = tempdir().unwrap();
    let rot_store = SqliteOAuthStore::open(rot_dir.path(), 300).unwrap();
    let rot_client = rot_store
        .register_client(
            ClientRegistrationRequest {
                redirect_uris: vec!["http://localhost:8080/cb".into()],
                ..Default::default()
            },
            &default_allowed_redirect_hosts(),
        )
        .unwrap();
    let mut seq = 0u64;
    let mut prev_refresh = "ref-init".to_string();
    rot_store
        .save_refresh_token(
            &prev_refresh,
            &PersistedRefreshTokenRecord {
                client_id: rot_client.client_id.clone(),
                scopes: vec!["gemini-workspace".into()],
                expires_at: far_future,
                resource: Some("http://127.0.0.1:7676/mcp".into()),
            },
        )
        .unwrap();

    let o_sqlite_rot = measure_ns(2_000, || {
        seq += 1;
        let next_acc = format!("acc-{seq}");
        let next_ref = format!("ref-{seq}");
        let pair = PersistedTokenPair {
            access_token_hash: next_acc,
            access_token: PersistedAccessTokenRecord {
                client_id: rot_client.client_id.clone(),
                scopes: vec!["gemini-workspace".into()],
                expires_at: far_future,
                resource: Some("http://127.0.0.1:7676/mcp".into()),
            },
            refresh_token_hash: next_ref.clone(),
            refresh_token: PersistedRefreshTokenRecord {
                client_id: rot_client.client_id.clone(),
                scopes: vec!["gemini-workspace".into()],
                expires_at: far_future,
                resource: Some("http://127.0.0.1:7676/mcp".into()),
            },
        };
        let ok = rot_store
            .save_token_pair_at(&pair, Some(&prev_refresh), 1_700_000_000)
            .unwrap();
        black_box(ok);
        prev_refresh = next_ref;
    });
    println!(
        "{:<40} {:>8.1} ns/op  ({:>10.0} ops/s) [prepare_cached + WAL]",
        "sqlite save_token_pair (rotation)",
        o_sqlite_rot,
        1_000_000_000.0 / o_sqlite_rot
    );
}
