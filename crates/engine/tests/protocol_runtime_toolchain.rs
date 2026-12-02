//! Offline deterministic integration tests for Goal 7:
//! Web / Protocol Sampling / Kaitai Format / App Experiment / Algorithm Differential Verification /
//! Cross-Platform Runtime (Hermes / IL2CPP / Flutter Blutter).
//!
//! Runs completely offline (loopback TcpListener + synthetic files + mock DeviceProxyOps)
//! without requiring external internet access or a physically connected Android device.

use craft_anything_engine::{CallOptions, Caller, Consent, Effects, Engine, Session, clean_room};
use craft_anything_engines::protocol_workers::{DeviceProxyOps, HERMES_MAGIC, SavedDeviceProxy, UNITY_METADATA_MAGIC, cleanup_device_proxy_with_ops};
use craft_anything_evidence::{ErrorCode, ToolError};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::thread;

const GOAL7_TOOLS: &[&str] = &["format_kaitai_inspect", "app_experiment", "network_replay", "protocol_sequence", "algorithm_verify", "runtime_analyze"];

fn deep_engine(dir: &Path) -> Engine {
    let mut s = Session::isolated(dir);
    s.settings.deep_mode = true;
    s.settings.engines.only_configured = true;
    Engine::new(s)
}

fn clean_room_engine(dir: &Path) -> Engine {
    let mut s = Session::isolated(dir);
    s.settings.deep_mode = false;
    s.settings.engines.only_configured = true;
    Engine::new(s)
}

fn call_evidence(engine: &Engine, tool: &str, params: Value) -> craft_anything_evidence::Evidence {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Ok(craft_anything_engine::ToolOutput::Evidence(ev)) => *ev,
        Ok(other) => panic!("expected Evidence from {tool}, got {other:?}"),
        Err(e) => panic!("expected Ok from {tool}, got error: {e:?}"),
    }
}

fn call_err(engine: &Engine, tool: &str, params: Value) -> ToolError {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Err(e) => e,
        Ok(other) => panic!("expected Err from {tool}, got Ok: {other:?}"),
    }
}

/// Spawn a deterministic local loopback HTTP server serving a fixed sequence of canned responses.
/// Returns `(origin, request_counter, join_handle)`.
type LoopbackServer = (String, Arc<AtomicUsize>, Arc<craft_anything_platform::sync::Mutex<Vec<String>>>, thread::JoinHandle<()>);

fn spawn_loopback_http(responses: Vec<String>) -> LoopbackServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let count = Arc::new(AtomicUsize::new(0));
    let seen_requests = Arc::new(craft_anything_platform::sync::Mutex::new(Vec::new()));
    let count_clone = Arc::clone(&count);
    let seen_clone = Arc::clone(&seen_requests);

    let handle = thread::spawn(move || {
        for resp in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            count_clone.fetch_add(1, Ordering::SeqCst);
            seen_clone.lock().unwrap_or_else(PoisonError::into_inner).push(req_text);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (origin, count, seen_requests, handle)
}

#[test]
fn goal7_tools_registered_honest_effects_and_clean_room_guarded() {
    let dir = tempfile::tempdir().unwrap();
    let cr = clean_room_engine(dir.path());
    let reg = cr.registry();

    for &id in GOAL7_TOOLS {
        let spec = reg.get(id).unwrap_or_else(|| panic!("Goal 7 tool '{id}' missing from registry"));
        assert!(!clean_room::allows(id), "Goal 7 tool '{id}' should require Deep mode");
        let err = call_err(&cr, id, json!({}));
        assert!(clean_room::is_refusal(&err), "Expected Clean Room refusal for '{id}', got {err:?}");

        match id {
            "app_experiment" => {
                assert!(spec.effects.contains(Effects::MUTATES_DEVICE | Effects::EXECUTES_FOREIGN_CODE | Effects::ACCESSES_NETWORK));
            }
            "network_replay" | "protocol_sequence" => {
                assert!(spec.effects.contains(Effects::ACCESSES_NETWORK));
            }
            "algorithm_verify" => {
                assert!(spec.effects.contains(Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE));
            }
            "runtime_analyze" => {
                assert!(spec.effects.contains(Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE));
            }
            "format_kaitai_inspect" => {
                assert!(spec.effects.contains(Effects::LAUNCHES_PROCESS));
            }
            _ => {}
        }
    }
}

#[test]
fn network_replay_enforces_origin_allowlist_redirects_redaction_and_truncation_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // 1. Out-of-scope baseline or variant rejected BEFORE sending any HTTP traffic.
    let err_out = call_err(
        &engine,
        "network_replay",
        json!({
            "action": "replay",
            "allowed_origins": ["http://127.0.0.1:9999"],
            "baseline_request": { "url": "http://127.0.0.1:9999/ok", "method": "GET" },
            "variant_requests": [
                { "name": "evil", "url": "https://other.invalid/leak", "method": "GET" }
            ]
        }),
    );
    assert_eq!(err_out.code, ErrorCode::BadInput);
    assert!(err_out.message.contains("outside allowed_origins"));

    // 2. Plaintext secret in sensitive header rejected.
    let err_secret = call_err(
        &engine,
        "network_replay",
        json!({
            "action": "replay",
            "allowed_origins": ["http://127.0.0.1:9999"],
            "baseline_request": {
                "url": "http://127.0.0.1:9999/auth",
                "method": "GET",
                "headers": { "Authorization": "Bearer super-secret-raw-token" }
            }
        }),
    );
    assert_eq!(err_secret.code, ErrorCode::BadInput);
    assert!(err_secret.message.contains("plaintext secret"));

    // 3. Live loopback replay with protected credential_file: secret sent to server, redacted in evidence!
    let cred_path = dir.path().join("creds.json");
    let secret_token = "Bearer TOP_SECRET_CRED_987654321";
    std::fs::write(&cred_path, json!({ "Authorization": secret_token }).to_string()).unwrap();

    let body1 = r#"{"status":"ok","nonce":"abc","user":"alice"}"#;
    let body2 = r#"{"status":"ok","nonce":"xyz","user":"alice"}"#;
    let resp1 = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body1.len(), body1);
    let resp2 = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body2.len(), body2);
    let (origin, count, seen, handle) = spawn_loopback_http(vec![resp1, resp2]);

    let ev = call_evidence(
        &engine,
        "network_replay",
        json!({
            "action": "replay",
            "allowed_origins": [&origin],
            "ignore_json_pointers": ["/nonce"],
            "baseline_request": {
                "url": format!("{origin}/api/profile"),
                "method": "GET",
                "credential_file": cred_path.display().to_string()
            },
            "variant_requests": [
                {
                    "name": "v1",
                    "url": format!("{origin}/api/profile?v=1"),
                    "method": "GET",
                    "credential_file": cred_path.display().to_string()
                }
            ]
        }),
    );
    handle.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert!(seen.lock().unwrap_or_else(PoisonError::into_inner)[0].contains(secret_token), "server should receive resolved credential header");

    let serialized_ev = serde_json::to_string(&ev).unwrap();
    assert!(!serialized_ev.contains("TOP_SECRET_CRED_987654321"), "plaintext secret MUST NEVER leak into evidence");
    assert_eq!(ev.result["variants"][0]["diff_against_baseline"]["raw_equal"], json!("false"));
    assert_eq!(ev.result["variants"][0]["diff_against_baseline"]["normalized_equal"], json!("true"));

    // 4. Manual redirect guard blocks cross-origin redirect without following.
    let redir = "HTTP/1.1 302 Found\r\nLocation: https://cross-origin.invalid/pwn\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string();
    let (origin_r, _cnt_r, _seen_r, handle_r) = spawn_loopback_http(vec![redir]);
    let err_redir = call_err(
        &engine,
        "network_replay",
        json!({
            "action": "replay",
            "allowed_origins": [&origin_r],
            "follow_same_origin_redirects": true,
            "baseline_request": { "url": format!("{origin_r}/redirect"), "method": "GET" }
        }),
    );
    handle_r.join().unwrap();
    assert_eq!(err_redir.code, ErrorCode::BadInput);
    assert!(err_redir.message.contains("cross-origin redirect"));

    // 5. Truncated response bodies MUST compare as Unknown (never false-equal on identical prefix).
    let long_a = format!("{{\"prefix\":\"same\",\"tail\":\"{}\"}}", "A".repeat(120));
    let long_b = format!("{{\"prefix\":\"same\",\"tail\":\"{}\"}}", "B".repeat(120));
    let r_a = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", long_a.len(), long_a);
    let r_b = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", long_b.len(), long_b);
    let (origin_t, _cnt_t, _seen_t, handle_t) = spawn_loopback_http(vec![r_a, r_b]);

    let ev_trunc = call_evidence(
        &engine,
        "network_replay",
        json!({
            "action": "replay",
            "allowed_origins": [&origin_t],
            "max_response_bytes": 24,
            "baseline_request": { "url": format!("{origin_t}/a"), "method": "GET" },
            "variant_requests": [{ "name": "b", "url": format!("{origin_t}/b"), "method": "GET" }]
        }),
    );
    handle_t.join().unwrap();
    assert_eq!(ev_trunc.result["baseline"]["body_truncated"], json!(true));
    assert_eq!(ev_trunc.result["variants"][0]["diff_against_baseline"]["raw_equal"], json!("unknown"));
    assert_eq!(ev_trunc.result["variants"][0]["diff_against_baseline"]["normalized_equal"], json!("unknown"));
}

#[test]
fn app_experiment_requires_explicit_device_package_preserves_proxy_ownership_and_pending_verification() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // Missing serial rejected.
    let err_no_serial = call_err(&engine, "app_experiment", json!({ "action": "preflight", "package": "com.example.app" }));
    assert_eq!(err_no_serial.code, ErrorCode::BadInput);
    assert_eq!(err_no_serial.details.as_ref().unwrap()["status"], json!("device_required"));

    // Missing package rejected.
    let err_no_pkg = call_err(&engine, "app_experiment", json!({ "action": "preflight", "serial": "emulator-5554" }));
    assert_eq!(err_no_pkg.code, ErrorCode::BadInput);
    assert_eq!(err_no_pkg.details.as_ref().unwrap()["status"], json!("package_required"));

    // Preflight returns pending_verification and limitation.
    let ev = call_evidence(&engine, "app_experiment", json!({ "action": "preflight", "serial": "emulator-5554", "package": "com.example.app" }));
    assert_eq!(ev.result["verification_status"], json!("pending_verification"));
    assert!(ev.limitations.iter().any(|l| l.code == "pending_verification"));

    // Proxy ownership matching restore vs external modification non-clobber.
    struct MockOps {
        proxy: RefCell<String>,
        reverses: RefCell<Vec<(String, String)>>,
        writes: RefCell<usize>,
    }
    impl DeviceProxyOps for MockOps {
        fn list_reverse(&self, _serial: &str) -> Result<Vec<(String, String)>, String> {
            Ok(self.reverses.borrow().clone())
        }
        fn remove_reverse(&self, _serial: &str, local: &str) -> Result<(), String> {
            self.reverses.borrow_mut().retain(|(l, _)| l != local);
            Ok(())
        }
        fn get_global_http_proxy(&self, _serial: &str) -> Result<String, String> {
            Ok(self.proxy.borrow().clone())
        }
        fn put_global_http_proxy(&self, _serial: &str, val: &str) -> Result<(), String> {
            *self.writes.borrow_mut() += 1;
            *self.proxy.borrow_mut() = val.to_string();
            Ok(())
        }
        fn delete_global_http_proxy(&self, _serial: &str) -> Result<(), String> {
            *self.writes.borrow_mut() += 1;
            *self.proxy.borrow_mut() = "null".into();
            Ok(())
        }
    }

    // Matching value restores previous proxy.
    let ops_match =
        MockOps { proxy: RefCell::new("127.0.0.1:8081".into()), reverses: RefCell::new(vec![("tcp:8081".into(), "tcp:8081".into())]), writes: RefCell::new(0) };
    let mut saved_match = Some(SavedDeviceProxy {
        serial: "emulator-5554".into(),
        port: 8081,
        written_value: "127.0.0.1:8081".into(),
        previous_value: Some("10.1.2.3:8080".into()),
        reverse_owned: true,
        last_error: None,
        pending_retry: false,
    });
    let r_match = cleanup_device_proxy_with_ops(&mut saved_match, &ops_match);
    assert!(r_match.proxy_restored);
    assert_eq!(ops_match.proxy.borrow().as_str(), "10.1.2.3:8080");
    assert!(saved_match.is_none());

    // Non-matching (user modified) value MUST NOT be overwritten.
    let ops_changed = MockOps {
        proxy: RefCell::new("192.168.50.10:3128".into()),
        reverses: RefCell::new(vec![("tcp:8081".into(), "tcp:8081".into())]),
        writes: RefCell::new(0),
    };
    let mut saved_changed = Some(SavedDeviceProxy {
        serial: "emulator-5554".into(),
        port: 8081,
        written_value: "127.0.0.1:8081".into(),
        previous_value: Some("10.1.2.3:8080".into()),
        reverse_owned: true,
        last_error: None,
        pending_retry: false,
    });
    let r_changed = cleanup_device_proxy_with_ops(&mut saved_changed, &ops_changed);
    assert!(!r_changed.proxy_restored);
    assert!(r_changed.proxy_skipped_external_change);
    assert_eq!(*ops_changed.writes.borrow(), 0);
    assert_eq!(ops_changed.proxy.borrow().as_str(), "192.168.50.10:3128");
}

#[test]
fn format_kaitai_inspect_validates_schema_reports_missing_dep_and_diffs_samples() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    let ksy_path = dir.path().join("packet.ksy");
    std::fs::write(&ksy_path, "meta:\n  id: demo_packet\n  endian: le\nseq:\n  - id: magic\n    type: u2\n  - id: flags\n    type: u1\n").unwrap();
    let sample_path = dir.path().join("sample.bin");
    std::fs::write(&sample_path, [0xde, 0xad, 0x01, 0xff]).unwrap();

    // 1. Schema validation succeeds for valid .ksy.
    let ev_schema = call_evidence(&engine, "format_kaitai_inspect", json!({ "action": "validate_schema", "ksy_path": ksy_path.display().to_string() }));
    assert_eq!(ev_schema.result["meta"]["id"], json!("demo_packet"));
    assert_eq!(ev_schema.result["assurance_level"], json!("static_candidate"));

    // 2. Custom processor rejected.
    let bad_ksy = dir.path().join("bad.ksy");
    std::fs::write(&bad_ksy, "meta:\n  id: bad_pkt\nseq:\n  - id: body\n    process: custom_py_eval\n").unwrap();
    let err_bad = call_err(&engine, "format_kaitai_inspect", json!({ "action": "validate_schema", "ksy_path": bad_ksy.display().to_string() }));
    assert_eq!(err_bad.code, ErrorCode::BadInput);

    // 3. Missing kaitaistruct dependency returns structured missing_dependency diagnostic.
    let ev_parse = call_evidence(
        &engine,
        "format_kaitai_inspect",
        json!({
            "action": "parse",
            "ksy_path": ksy_path.display().to_string(),
            "sample_paths": [sample_path.display().to_string()]
        }),
    );
    assert_eq!(ev_parse.result["status"], json!("missing_dependency"));
    assert_eq!(ev_parse.result["missing_dependency"]["dependency"], json!("kaitaistruct"));

    // 4. Multi-sample field diff records changed fields, coverage ratio, and trailing/truncation limitations.
    let ev_diff = call_evidence(
        &engine,
        "format_kaitai_inspect",
        json!({
            "action": "diff",
            "parsed_samples": [
                {
                    "sample_label": "s1.bin",
                    "sample_size": 10,
                    "consumed_bytes": 8,
                    "trailing_bytes": 2,
                    "truncated": false,
                    "fields": [
                        { "path": "magic", "type": "int", "value": 4660, "start": 0, "end": 2 },
                        { "path": "flags", "type": "int", "value": 1, "start": 2, "end": 3 }
                    ]
                },
                {
                    "sample_label": "s2.bin",
                    "sample_size": 10,
                    "consumed_bytes": 10,
                    "trailing_bytes": 0,
                    "truncated": true,
                    "fields": [
                        { "path": "magic", "type": "int", "value": 4660, "start": 0, "end": 2 },
                        { "path": "flags", "type": "int", "value": 2, "start": 2, "end": 3 }
                    ]
                }
            ]
        }),
    );
    assert_eq!(ev_diff.result["pairwise_diffs"][0]["matched_fields"], json!(1));
    assert_eq!(ev_diff.result["pairwise_diffs"][0]["differing_fields"], json!(1));
    assert!(ev_diff.limitations.iter().any(|l| l.code == "trailing_unparsed_bytes"));
    assert!(ev_diff.limitations.iter().any(|l| l.code == "truncated_field_list"));
}

#[test]
fn protocol_sequence_correlates_steps_redacts_secrets_and_rejects_out_of_scope_origin() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // 1. Out-of-scope origin rejected.
    let err = call_err(
        &engine,
        "protocol_sequence",
        json!({
            "action": "model",
            "allowed_origins": ["https://api.example.com"],
            "steps": [
                { "step_id": "s1", "url": "https://other.example.com/init", "method": "GET" }
            ]
        }),
    );
    assert_eq!(err.code, ErrorCode::BadInput);

    // 2. Live 2-step correlation replay over loopback: step1 yields nonce + sensitive token -> step2 consumes both!
    let body1 = r#"{"nonce":"n-777","token":"SECRET_SESSION_XYZ_123"}"#;
    let body2 = r#"{"accepted":true}"#;
    let r1 = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body1.len(), body1);
    let r2 = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body2.len(), body2);
    let (origin, count, seen, handle) = spawn_loopback_http(vec![r1, r2]);

    let ev = call_evidence(
        &engine,
        "protocol_sequence",
        json!({
            "action": "replay",
            "allowed_origins": [&origin],
            "steps": [
                {
                    "step_id": "auth_init",
                    "url": format!("{origin}/init"),
                    "method": "GET",
                    "extract": [
                        { "var_name": "nonce", "source": "json_pointer", "selector": "/nonce", "sensitive": false },
                        { "var_name": "session_token", "source": "json_pointer", "selector": "/token", "sensitive": true }
                    ]
                },
                {
                    "step_id": "auth_confirm",
                    "url": format!("{origin}/confirm?n={{{{nonce}}}}"),
                    "method": "POST",
                    "headers": { "Authorization": "Bearer {{session_token}}" },
                    "body": "{\"nonce\":\"{{nonce}}\"}"
                }
            ]
        }),
    );
    handle.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert!(seen.lock().unwrap_or_else(PoisonError::into_inner)[1].contains("n-777"));
    assert!(seen.lock().unwrap_or_else(PoisonError::into_inner)[1].contains("SECRET_SESSION_XYZ_123"));

    let raw_ev = serde_json::to_string(&ev).unwrap();
    assert!(!raw_ev.contains("SECRET_SESSION_XYZ_123"), "sensitive extracted token MUST be redacted in evidence");
    assert_eq!(ev.result["dependency_edges"].as_array().unwrap().len(), 2);
}

#[test]
fn algorithm_verify_checks_all_match_single_mismatch_and_finite_domain_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let engine = deep_engine(dir.path());

    // 1. All-match across boundary + random + captured_payload.
    let ev_pass = call_evidence(
        &engine,
        "algorithm_verify",
        json!({
            "action": "compare_vectors",
            "vectors": [
                {
                    "id": "b0",
                    "category": "boundary",
                    "input_preview": "",
                    "oracle": { "exit_code": 0, "stdout_hex": "e3b0c442" },
                    "candidate": { "exit_code": 0, "stdout_hex": "e3b0c442" }
                },
                {
                    "id": "r1",
                    "category": "random",
                    "input_preview": "rand",
                    "oracle": { "exit_code": 0, "stdout_utf8": "sig-ok" },
                    "candidate": { "exit_code": 0, "stdout_utf8": "sig-ok" }
                },
                {
                    "id": "c1",
                    "category": "captured_payload",
                    "input_preview": "cap",
                    "oracle": { "exit_code": 0, "stdout_hex": "0a0b0c", "side_effects": { "counter": "1" } },
                    "candidate": { "exit_code": 0, "stdout_hex": "0a0b0c", "side_effects": { "counter": "1" } }
                }
            ]
        }),
    );
    assert_eq!(ev_pass.result["report"]["all_matched"], json!(true));
    assert_eq!(ev_pass.result["report"]["matched_vectors"], json!(3));
    assert_eq!(ev_pass.result["report"]["verification_mode"], json!("finite_vectors"));
    assert_eq!(ev_pass.result["report"]["proves_whole_domain_equivalence"], json!(false));
    assert!(ev_pass.limitations.iter().any(|l| l.code == "finite_input_domain_only"));

    // 2. Single-vector mismatch locates exact byte offset.
    let ev_fail = call_evidence(
        &engine,
        "algorithm_verify",
        json!({
            "action": "compare_vectors",
            "vectors": [
                {
                    "id": "v_ok",
                    "category": "boundary",
                    "oracle": { "exit_code": 0, "stdout_hex": "11223344" },
                    "candidate": { "exit_code": 0, "stdout_hex": "11223344" }
                },
                {
                    "id": "v_bad",
                    "category": "captured_payload",
                    "oracle": { "exit_code": 0, "stdout_hex": "11223344" },
                    "candidate": { "exit_code": 0, "stdout_hex": "1122ff44" }
                }
            ]
        }),
    );
    assert_eq!(ev_fail.result["report"]["all_matched"], json!(false));
    assert_eq!(ev_fail.result["report"]["mismatched_vectors"], json!(1));
    assert_eq!(ev_fail.result["report"]["outcomes"][1]["first_diff_byte"], json!(2));
}

#[test]
fn runtime_analyze_routes_hermes_il2cpp_and_blutter_backend_build_required() {
    let dir = tempfile::tempdir().unwrap();

    // Configure a synthetic blutter executable inside the isolated managed store WITHOUT a prebuilt `bin/blutter_dartvm3.4.0_android_arm64`!
    let mut s = Session::isolated(dir.path());
    s.settings.deep_mode = true;
    s.settings.engines.only_configured = true;
    let blutter_dir = s.settings.engine_store_dir().join("blutter");
    std::fs::create_dir_all(&blutter_dir).unwrap();
    let blutter_exe = blutter_dir.join(if cfg!(windows) { "blutter.exe" } else { "blutter" });
    std::fs::write(&blutter_exe, "#!/bin/sh\necho stub\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&blutter_exe).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&blutter_exe, perms).unwrap();
    }
    let engine = Engine::new(s);

    // 1. Hermes HBC v76 routing & dependency diagnostic.
    let hbc_path = dir.path().join("index.android.bundle");
    let mut hbc = vec![0u8; 64];
    hbc[..8].copy_from_slice(&HERMES_MAGIC);
    hbc[8..12].copy_from_slice(&76u32.to_le_bytes());
    hbc[32..36].copy_from_slice(&64u32.to_le_bytes());
    std::fs::write(&hbc_path, &hbc).unwrap();

    let ev_hermes = call_evidence(&engine, "runtime_analyze", json!({ "action": "hermes", "path": hbc_path.display().to_string() }));
    assert_eq!(ev_hermes.result["hermes_header"]["is_hermes_bytecode"], json!(true));
    assert_eq!(ev_hermes.result["hermes_header"]["bytecode_version"], json!(76));
    assert_eq!(ev_hermes.result["status"], json!("missing_dependency"));

    // 2. IL2CPP missing global-metadata.dat detection.
    let il2cpp_dir = dir.path().join("unity");
    std::fs::create_dir_all(&il2cpp_dir).unwrap();
    let il2cpp_so = il2cpp_dir.join("libil2cpp.so");
    let mut elf_il2cpp = vec![0u8; 64];
    elf_il2cpp[..4].copy_from_slice(b"\x7fELF");
    elf_il2cpp[5] = 1; // little-endian
    elf_il2cpp[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf_il2cpp.extend_from_slice(b"il2cpp_init\0");
    std::fs::write(&il2cpp_so, &elf_il2cpp).unwrap();

    let ev_il2_missing = call_evidence(&engine, "runtime_analyze", json!({ "action": "il2cpp", "path": il2cpp_so.display().to_string() }));
    assert_eq!(ev_il2_missing.result["status"], json!("missing_metadata"));

    // Add valid global-metadata.dat -> detects metadata version 29 and reports missing il2cppdumper.
    let meta_path = il2cpp_dir.join("global-metadata.dat");
    let mut meta = vec![0u8; 16];
    meta[..4].copy_from_slice(&UNITY_METADATA_MAGIC.to_le_bytes());
    meta[4..8].copy_from_slice(&29u32.to_le_bytes());
    std::fs::write(&meta_path, &meta).unwrap();

    let ev_il2_valid = call_evidence(
        &engine,
        "runtime_analyze",
        json!({
            "action": "il2cpp",
            "path": il2cpp_so.display().to_string(),
            "metadata_path": meta_path.display().to_string()
        }),
    );
    assert_eq!(ev_il2_valid.result["metadata"]["valid"], json!(true));
    assert_eq!(ev_il2_valid.result["metadata"]["version"], json!(29));
    assert_eq!(ev_il2_valid.result["status"], json!("missing_dependency"));

    // 3. Flutter arm64-v8a with Dart 3.4.0 + compressed-pointers + installed blutter stub -> backend_build_required!
    let flutter_dir = dir.path().join("flutter_app");
    std::fs::create_dir_all(&flutter_dir).unwrap();
    let libapp = flutter_dir.join("libapp.so");
    let mut app_elf = vec![0u8; 64];
    app_elf[..4].copy_from_slice(b"\x7fELF");
    app_elf[5] = 1;
    app_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    app_elf.extend_from_slice(b"_kDartVmSnapshotData\x000123456789abcdef0123456789abcdef product compressed-pointers\x00");
    std::fs::write(&libapp, &app_elf).unwrap();

    let libflutter = flutter_dir.join("libflutter.so");
    let mut flt_elf = vec![0u8; 64];
    flt_elf[..4].copy_from_slice(b"\x7fELF");
    flt_elf[5] = 1;
    flt_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    flt_elf.extend_from_slice(b"libflutter.so\x003.4.0 (stable)\x00");
    std::fs::write(&libflutter, &flt_elf).unwrap();

    let ev_flutter = call_evidence(
        &engine,
        "runtime_analyze",
        json!({
            "action": "flutter",
            "path": libapp.display().to_string(),
            "engine_path": libflutter.display().to_string()
        }),
    );
    assert_eq!(ev_flutter.result["status"], json!("backend_build_required"));
    assert_eq!(ev_flutter.result["dart_version"], json!("3.4.0"));
    assert!(ev_flutter.result["expected_binary"].as_str().unwrap().starts_with("blutter_dartvm3.4.0_android_arm64"));
}
