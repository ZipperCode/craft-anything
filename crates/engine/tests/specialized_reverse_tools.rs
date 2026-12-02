//! Comprehensive offline behavior tests for Goal 10 (10 specialized reverse engineering tools):
//! 1. Web reverse: `js_hook_preset`, `browser_reverse_session`, `websocket_observe`
//! 2. Android & dynamic evidence: `droidasc`, `android_native_workflow`, `reverse_dynamic_evidence`
//! 3. Triage, security, crashdump & Windows host: `triage`, `security_scan`, `crashdump_inspect`, `windows_observe`
//!
//! Verifies happy paths, error/boundary/cross-platform degradation paths, Clean Room vs Deep Mode
//! authorization boundaries, synthetic APK/ZIP, Minidump (`MDMP`), ELF Core (`ET_CORE`), HAR/JSONL
//! WebSocket captures, and strict secret redaction (zero raw secret leakage).

use craft_anything_engine::{CallOptions, Caller, Consent, Engine, Session, ToolOutput, clean_room};
use craft_anything_evidence::{ErrorCode, Evidence, ToolError};
use craft_anything_testkit::electron::zip_stored;
use serde_json::{Value, json};
use std::path::Path;

const CLEAN_ROOM_GOAL10_TOOLS: &[&str] = &["js_hook_preset", "droidasc", "triage", "security_scan", "crashdump_inspect"];
const DEEP_ONLY_GOAL10_TOOLS: &[&str] =
    &["browser_reverse_session", "websocket_observe", "android_native_workflow", "reverse_dynamic_evidence", "windows_observe"];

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

fn call_ev(engine: &Engine, tool: &str, params: Value) -> Evidence {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Ok(ToolOutput::Evidence(ev)) => *ev,
        Ok(other) => panic!("expected Evidence from {tool}, got {other:?}"),
        Err(e) => panic!("expected Ok from {tool}, got Err: {e:?}"),
    }
}

fn call_err(engine: &Engine, tool: &str, params: Value) -> ToolError {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Err(e) => e,
        Ok(other) => panic!("expected Err from {tool}, got Ok: {other:?}"),
    }
}

// ============================================================================
// Clean Room vs Deep Mode permission boundary verification
// ============================================================================

#[test]
fn clean_room_and_deep_mode_boundaries_match_goal10_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cr = clean_room_engine(dir.path());
    let reg = cr.registry();

    for id in CLEAN_ROOM_GOAL10_TOOLS {
        assert!(reg.get(id).is_some(), "missing registered tool {id}");
        assert!(clean_room::allows(id), "{id} MUST be allowed in Clean Room");
    }
    for id in DEEP_ONLY_GOAL10_TOOLS {
        assert!(reg.get(id).is_some(), "missing registered tool {id}");
        assert!(!clean_room::allows(id), "{id} MUST be Deep-Mode only (excluded from Clean Room)");
        let err = call_err(&cr, id, json!({}));
        assert!(clean_room::is_refusal(&err), "{id} should be refused in Clean Room, got {err:?}");
    }

    // Confirm Clean Room tools actually execute in Clean Room mode
    let ev = call_ev(&cr, "js_hook_preset", json!({ "action": "list" }));
    assert!(ev.result["preset_count"].as_u64().unwrap_or(0) >= 8);
}

// ============================================================================
// 1. Web Reverse Tools: js_hook_preset, browser_reverse_session, websocket_observe
// ============================================================================

#[test]
fn js_hook_preset_lists_core_presets_renders_filtered_script_and_rejects_unknown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cr = clean_room_engine(dir.path());

    let list_ev = call_ev(&cr, "js_hook_preset", json!({ "action": "list" }));
    let preset_ids: Vec<&str> = list_ev.result["presets"].as_array().expect("presets array").iter().filter_map(|p| p["id"].as_str()).collect();
    for expected in ["xhr_fetch", "websocket", "webcrypto", "json_serde", "storage_cookie", "anti_debug_bypass", "eval_function", "dom_events"] {
        assert!(preset_ids.contains(&expected), "missing core preset {expected}");
    }

    let render_ev = call_ev(
        &cr,
        "js_hook_preset",
        json!({
            "action": "render",
            "preset": "webcrypto",
            "filter_keywords": ["AES-GCM", "sign"],
            "max_captures": 42,
            "redact_keys": ["x-auth-sig"],
            "include_stack_trace": true,
            "format": "devtools",
            "capture_key": "__cryptoCap"
        }),
    );
    let script = render_ev.result["script"].as_str().expect("script string");
    assert!(script.contains("crypto.subtle"));
    assert!(script.contains("MAX_CAPTURES = 42"));
    assert!(script.contains("x-auth-sig"));
    assert_eq!(render_ev.result["retrieval_expression"].as_str(), Some("globalThis.__cryptoCap || []"));

    // Error path: unknown preset
    let err = call_err(&cr, "js_hook_preset", json!({ "action": "render", "preset": "not_a_real_preset" }));
    assert_eq!(err.code, ErrorCode::BadInput);
}

#[test]
fn browser_reverse_session_lifecycle_and_honest_cdp_degradation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let eng = deep_engine(dir.path());

    // Status when no browser CDP is connected
    let st = call_ev(&eng, "browser_reverse_session", json!({ "action": "status" }));
    assert_eq!(st.result["cdp_connected"], json!(false));
    assert_eq!(st.result["status"], json!("cdp_not_connected"));
    assert!(!st.result["degraded_guidance"].as_array().expect("guidance").is_empty());

    // Start registers a runtime_session and honestly reports no live CDP
    let started =
        call_ev(&eng, "browser_reverse_session", json!({ "action": "start", "target_url": "https://app.example.test/login?token=supersecret123456" }));
    let sid = started.result["session_id"].as_str().expect("session_id").to_string();
    assert_eq!(started.result["cdp_connected"], json!(false));
    assert_eq!(started.result["status"], json!("registered_without_cdp"));
    assert!(!started.result["session"]["target_summary"].as_str().unwrap_or("").contains("supersecret123456"));

    // Inject preset stages script without faking live CDP execution
    let injected =
        call_ev(&eng, "browser_reverse_session", json!({ "action": "inject_preset", "session_id": sid, "preset": "xhr_fetch", "filter_keywords": ["/api/"] }));
    assert_eq!(injected.result["injected_live"], json!(false));
    assert_eq!(injected.result["status"], json!("staged_without_cdp"));
    assert!(injected.result["rendered_hook"]["script"].as_str().expect("script").contains("XMLHttpRequest"));

    // Snapshot returns buffered session counts & restore plan
    let snap = call_ev(&eng, "browser_reverse_session", json!({ "action": "snapshot", "session_id": sid }));
    assert_eq!(snap.result["live_cdp_captured"], json!(false));
    assert!(snap.result["counts"]["total_events"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(snap.result["restore_plan"]["session_id"].as_str(), Some(sid.as_str()));

    // Stop transitions session to closed; injecting into closed session fails cleanly
    let stopped = call_ev(&eng, "browser_reverse_session", json!({ "action": "stop", "session_id": sid }));
    assert_eq!(stopped.result["session_status"], json!("closed"));

    let err = call_err(&eng, "browser_reverse_session", json!({ "action": "inject_preset", "session_id": sid, "preset": "websocket" }));
    assert_eq!(err.code, ErrorCode::BadInput);
}

#[test]
fn websocket_observe_parses_har_and_jsonl_filters_and_redacts_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let eng = deep_engine(dir.path());

    // 1. HAR _webSocketMessages fixture (including JSON secret + protobuf binary frame)
    let har_path = dir.path().join("capture.har");
    let har = json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "_requestId": "ws_conn_1",
                "request": { "url": "wss://ws.example.test/stream?access_token=tok_verysecret_987654" },
                "_webSocketMessages": [
                    { "type": "send", "opcode": 1, "time": 1700000001.0, "data": "{\"action\":\"auth\",\"password\":\"MySuperSecretPass!99\"}" },
                    { "type": "receive", "opcode": 1, "time": 1700000002.0, "data": "{\"action\":\"ack\",\"ok\":true}" },
                    { "type": "receive", "opcode": 2, "time": 1700000003.0, "data": "089601120474657374" }
                ]
            }]
        }
    });
    std::fs::write(&har_path, serde_json::to_vec(&har).expect("har json")).expect("write har");

    let inspected = call_ev(&eng, "websocket_observe", json!({ "action": "inspect_capture", "path": har_path.display().to_string() }));
    assert_eq!(inspected.result["source_origin"], json!("offline_capture_file"));
    assert_eq!(inspected.result["detected_format"], json!("har"));
    assert_eq!(inspected.result["total_frames"], json!(3));

    // Verify redaction of sensitive URL token and JSON password
    let dumped = serde_json::to_string(&inspected.result).expect("json");
    assert!(!dumped.contains("tok_verysecret_987654"), "WS URL token must be redacted");
    assert!(!dumped.contains("MySuperSecretPass!99"), "WS JSON password must be redacted");

    // Verify protobuf detection on binary hex frame (0x08 0x96 0x01 0x12 0x04 "test")
    let bin_filtered =
        call_ev(&eng, "websocket_observe", json!({ "action": "filter", "path": har_path.display().to_string(), "direction": "recv", "opcode": "binary" }));
    assert_eq!(bin_filtered.result["matched_frames"], json!(1));
    assert_eq!(bin_filtered.result["frames"][0]["payload_kind"], json!("protobuf_candidate"));

    // 2. CDP JSONL fixture + summarize
    let jsonl_path = dir.path().join("cdp.jsonl");
    let jsonl = [
        r#"{"method":"Network.webSocketCreated","params":{"requestId":"req_42","url":"wss://chat.example.test/v2"}}"#,
        r#"{"method":"Network.webSocketFrameSent","params":{"requestId":"req_42","timestamp":10.1,"response":{"opcode":1,"payloadData":"{\"op\":\"subscribe\",\"topic\":\"orders\"}"}}}"#,
        r#"{"method":"Network.webSocketFrameReceived","params":{"requestId":"req_42","timestamp":10.2,"response":{"opcode":1,"payloadData":"{\"op\":\"tick\",\"price\":100}"}}}"#,
    ]
    .join("\n");
    std::fs::write(&jsonl_path, jsonl).expect("write jsonl");

    let summary = call_ev(&eng, "websocket_observe", json!({ "action": "summarize", "path": jsonl_path.display().to_string(), "session_id": "req_42" }));
    assert_eq!(summary.result["detected_format"], json!("cdp_jsonl"));
    assert_eq!(summary.result["matched_frames"], json!(2));
    assert_eq!(summary.result["detected_message_types"]["op=subscribe"], json!(1));
    assert_eq!(summary.result["detected_message_types"]["op=tick"], json!(1));

    // Error path: invalid direction
    let err = call_err(&eng, "websocket_observe", json!({ "action": "filter", "path": jsonl_path.display().to_string(), "direction": "sideways" }));
    assert_eq!(err.code, ErrorCode::BadInput);
}

// ============================================================================
// 2. Android & Dynamic Evidence Tools: droidasc, android_native_workflow, reverse_dynamic_evidence
// ============================================================================

fn build_synthetic_packed_apk() -> Vec<u8> {
    let manifest = br#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.packed">
    <application android:name="com.stub.StubApp" android:debuggable="true">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>"#;
    let fake_jiagu_so = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\xb7\x00\x01\x00\x00\x00JNI_OnLoad RegisterNatives frida-server TracerPid /proc/self/status";
    // Deterministic high-entropy pseudo-random bytes (LCG over 256 byte values)
    let mut high_ent = Vec::with_capacity(4096);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..4096 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        high_ent.push((x >> 24) as u8);
    }
    zip_stored(&[
        ("AndroidManifest.xml", manifest),
        ("classes.dex", b"dex\n035\0CertificatePinner checkServerTrusted magisk"),
        ("lib/arm64-v8a/libjiagu_a64.so", fake_jiagu_so),
        ("assets/encrypted.bin", &high_ent),
    ])
}

#[test]
fn droidasc_detects_packer_stub_anti_frida_and_high_entropy_in_clean_room() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cr = clean_room_engine(dir.path());
    let apk_path = dir.path().join("packed.apk");
    std::fs::write(&apk_path, build_synthetic_packed_apk()).expect("write synthetic apk");

    let ev = call_ev(&cr, "droidasc", json!({ "path": apk_path.display().to_string() }));
    assert_eq!(ev.result["protection_profile"], json!("packed_or_hardened"));
    let packers = ev.result["detected_packers"].as_array().expect("packers");
    assert!(packers.iter().any(|p| p == "360_qihoo_jiagu"));
    assert_eq!(ev.result["manifest_application"], json!("com.stub.StubApp"));

    let categories: Vec<&str> = ev.result["findings"].as_array().expect("findings").iter().filter_map(|f| f["category"].as_str()).collect();
    assert!(categories.contains(&"packer"));
    assert!(categories.contains(&"anti_frida"));
    assert!(categories.contains(&"anti_debug"));
    assert!(categories.contains(&"ssl_pinning"));
    assert!(categories.contains(&"high_entropy"));

    let route = ev.result["recommended_route"].as_array().expect("route");
    assert!(route.iter().any(|t| t == "dex_unpack"));
    assert!(route.iter().any(|t| t == "so_dump_repair"));
}

#[test]
fn android_native_workflow_and_reverse_dynamic_evidence_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let eng = deep_engine(dir.path());
    let apk_path = dir.path().join("target.apk");
    std::fs::write(&apk_path, build_synthetic_packed_apk()).expect("write apk");

    // 1. Run droidasc first so its evidence is in the session ledger
    let droid_ev = call_ev(&eng, "droidasc", json!({ "path": apk_path.display().to_string() }));

    // 2. Plan G0-G4 workflow
    let planned = call_ev(
        &eng,
        "android_native_workflow",
        json!({
            "action": "plan",
            "workflow_id": "wf_android_test",
            "path": apk_path.display().to_string(),
            "target_abi": "arm64-v8a"
        }),
    );
    assert_eq!(planned.result["workflow_id"], json!("wf_android_test"));
    assert_eq!(planned.result["auto_executed_dynamic_hooks"], json!(false));
    assert_eq!(planned.result["workflow"]["steps"].as_array().expect("steps").len(), 5);
    assert!(planned.result["existing_evidence_ids"].as_array().expect("existing_evidence_ids").iter().any(|id| id == droid_ev.id.as_str()));

    // 3. Record standardized dynamic evidence with checked u64 RVA math and bind to workflow step
    let dyn_ev = call_ev(
        &eng,
        "reverse_dynamic_evidence",
        json!({
            "kind": "jni_trace",
            "summary": "Observed JNI sign() call in libjiagu_a64.so",
            "module": "libjiagu_a64.so",
            "module_base": "0x7000000000",
            "runtime_va": "0x7000012340",
            "static_base": "0x100000",
            "symbol": "Java_com_example_Sign_hash",
            "device_abi": "arm64-v8a",
            "os": "android-14",
            "pid": 12345,
            "started_at": "2026-12-02T00:00:00Z",
            "workflow_id": "wf_android_test",
            "step_id": "g3_dynamic_jni_verify",
            "payload": { "args": ["hello"], "ret": "deadbeef" }
        }),
    );
    assert_eq!(dyn_ev.result["coordinates"]["rva"], json!("0x12340"));
    assert_eq!(dyn_ev.result["coordinates"]["static_va"], json!("0x112340"));
    assert_eq!(dyn_ev.result["coordinates"]["coordinate_provenance"], json!("caller_supplied_dynamic_observation"));
    assert_eq!(dyn_ev.result["workflow_linked"], json!(true));
    assert!(dyn_ev.execution_binding.is_some());

    // 4. Advance G0 step to running/status check
    let adv = call_ev(
        &eng,
        "android_native_workflow",
        json!({
            "action": "advance",
            "workflow_id": "wf_android_test",
            "step_id": "g0_container_triage",
            "step_status": "running",
            "evidence_ids": [droid_ev.id]
        }),
    );
    assert_eq!(adv.result["workflow_id"], json!("wf_android_test"));

    let st = call_ev(&eng, "android_native_workflow", json!({ "action": "status", "workflow_id": "wf_android_test" }));
    assert_eq!(st.result["total_steps"], json!(5));

    // Error path: runtime_va < module_base underflow must be rejected cleanly
    let underflow = call_err(
        &eng,
        "reverse_dynamic_evidence",
        json!({
            "kind": "hook",
            "summary": "Underflow test",
            "module": "libfoo.so",
            "module_base": "0x7000010000",
            "runtime_va": "0x7000000010"
        }),
    );
    assert_eq!(underflow.code, ErrorCode::BadInput);
}

// ============================================================================
// 3. Triage, Security Scan, Crashdump Inspect, Windows Observe
// ============================================================================

#[test]
fn triage_identifies_format_chunked_entropy_and_skills_in_clean_room() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cr = clean_room_engine(dir.path());

    // High-entropy synthetic APK
    let apk_path = dir.path().join("sample.apk");
    std::fs::write(&apk_path, build_synthetic_packed_apk()).expect("write apk");
    let ev = call_ev(&cr, "triage", json!({ "path": apk_path.display().to_string(), "chunk_size": 1024 }));
    assert_eq!(ev.result["format"], json!("apk"));
    assert_eq!(ev.result["sha256"].as_str().map(str::len), Some(64));
    assert!(ev.result["entropy"]["high_entropy_chunks"].as_u64().unwrap_or(0) >= 1);
    let skills = ev.result["matched_skills"].as_array().expect("skills");
    assert!(skills.iter().any(|s| s == "android-reverse"));

    // JS source file
    let js_path = dir.path().join("bundle.js");
    std::fs::write(&js_path, "const api = 'https://api.example.test'; function run() { return api; }\n").expect("write js");
    let js_ev = call_ev(&cr, "triage", json!({ "path": js_path.display().to_string() }));
    assert_eq!(js_ev.result["format"], json!("js"));
    assert!(js_ev.result["matched_skills"].as_array().expect("skills").iter().any(|s| s == "web-protocol-reverse"));
}

#[test]
fn security_scan_detects_findings_and_strictly_redacts_all_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cr = clean_room_engine(dir.path());

    // Build synthetic secrets dynamically so repository source contains no raw secret literals
    let fake_aws = ["AKIA", "0123456789ABCDEF"].concat();
    let fake_gh = ["ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].concat();
    let fake_pem_hdr = ["-----BEGIN ", "RSA PRIVATE KEY", "-----"].concat();
    let fake_pass = "SuperSecretProdPassword#2026";
    let sample_file = dir.path().join("config.js");
    let content = format!(
        "const aws = '{fake_aws}';\n\
         const gh = '{fake_gh}';\n\
         const pem = '{fake_pem_hdr}';\n\
         const password = \"{fake_pass}\";\n\
         const cipher = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n\
         const iv = new IvParameterSpec(\"1234567890abcdef\");\n\
         // android:debuggable=\"true\"\n\
         const tls = {{ rejectUnauthorized: false }};\n"
    );
    std::fs::write(&sample_file, content).expect("write sample config");

    let ev = call_ev(&cr, "security_scan", json!({ "path": sample_file.display().to_string() }));
    assert_eq!(ev.result["redaction_enforced"], json!(true));
    assert!(ev.result["severity_counts"]["critical"].as_u64().unwrap_or(0) >= 3);
    assert!(ev.result["severity_counts"]["high"].as_u64().unwrap_or(0) >= 4);

    // CRITICAL INVARIANT: full raw secrets MUST NEVER appear anywhere in the Evidence JSON!
    let serialized = serde_json::to_string(&ev).expect("serialize evidence");
    assert!(!serialized.contains(&fake_aws), "raw AWS key leaked into security_scan output!");
    assert!(!serialized.contains(&fake_gh), "raw GitHub token leaked into security_scan output!");
    assert!(!serialized.contains(&fake_pem_hdr), "raw PEM header leaked unredacted!");
    assert!(!serialized.contains(fake_pass), "raw password leaked into security_scan output!");
    assert!(serialized.contains("<redacted:"), "redacted placeholder must be present");
}

#[test]
fn crashdump_inspect_parses_synthetic_minidump_and_elf_core_in_clean_room() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cr = clean_room_engine(dir.path());

    // 1. Minimal synthetic Windows Minidump (MDMP)
    let mut mdmp = vec![0u8; 2048];
    mdmp[0..4].copy_from_slice(b"MDMP");
    mdmp[4..8].copy_from_slice(&0x0000_A793u32.to_le_bytes());
    mdmp[8..12].copy_from_slice(&3u32.to_le_bytes()); // 3 streams
    mdmp[12..16].copy_from_slice(&32u32.to_le_bytes());
    // Directory: SystemInfo(7)@128, ModuleList(4)@256, Exception(6)@512
    let entries: [(u32, u32, u32); 3] = [(7, 56, 128), (4, 4 + 108, 256), (6, 168, 512)];
    for (i, (ty, sz, rva)) in entries.iter().enumerate() {
        let o = 32 + i * 12;
        mdmp[o..o + 4].copy_from_slice(&ty.to_le_bytes());
        mdmp[o + 4..o + 8].copy_from_slice(&sz.to_le_bytes());
        mdmp[o + 8..o + 12].copy_from_slice(&rva.to_le_bytes());
    }
    // SystemInfo: x86_64 (9), Windows 10.0.22621
    mdmp[128..130].copy_from_slice(&9u16.to_le_bytes());
    mdmp[128 + 6] = 4;
    mdmp[128 + 8..128 + 12].copy_from_slice(&10u32.to_le_bytes());
    mdmp[128 + 16..128 + 20].copy_from_slice(&22621u32.to_le_bytes());
    // Module UTF-16LE name @ 1024
    let mod_utf16: Vec<u16> = "C:\\target\\crashme.exe".encode_utf16().collect();
    mdmp[1024..1028].copy_from_slice(&((mod_utf16.len() * 2) as u32).to_le_bytes());
    for (i, u) in mod_utf16.iter().enumerate() {
        mdmp[1028 + i * 2..1030 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    // ModuleList @ 256
    mdmp[256..260].copy_from_slice(&1u32.to_le_bytes());
    mdmp[260..268].copy_from_slice(&0x0000_7FF7_0000_0000u64.to_le_bytes());
    mdmp[268..272].copy_from_slice(&0x10000u32.to_le_bytes());
    mdmp[280..284].copy_from_slice(&1024u32.to_le_bytes());
    // Exception @ 512: ACCESS_VIOLATION at 0x00007ff700004444
    mdmp[512..516].copy_from_slice(&777u32.to_le_bytes());
    mdmp[520..524].copy_from_slice(&0xC000_0005u32.to_le_bytes());
    mdmp[536..544].copy_from_slice(&0x0000_7FF7_0000_4444u64.to_le_bytes());

    let mdmp_path = dir.path().join("sample.dmp");
    std::fs::write(&mdmp_path, &mdmp).expect("write dmp");
    let mdmp_ev = call_ev(&cr, "crashdump_inspect", json!({ "path": mdmp_path.display().to_string() }));
    assert_eq!(mdmp_ev.result["format"], json!("windows_minidump"));
    assert_eq!(mdmp_ev.result["architecture"], json!("x86_64"));
    assert_eq!(mdmp_ev.result["process_name"], json!("crashme.exe"));
    assert_eq!(mdmp_ev.result["exception"]["name"], json!("EXCEPTION_ACCESS_VIOLATION"));
    assert_eq!(mdmp_ev.result["exception"]["address"], json!("0x00007ff700004444"));

    // 2. Minimal synthetic Linux ELF64 Core Dump (ET_CORE + PT_NOTE: NT_PRPSINFO + NT_PRSTATUS + NT_FILE)
    let mut notes = Vec::new();
    let append_note = |out: &mut Vec<u8>, name: &str, ty: u32, desc: &[u8]| {
        let mut nb = name.as_bytes().to_vec();
        nb.push(0);
        out.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&nb);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(desc);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };
    let mut prps = vec![0u8; 136];
    prps[24..28].copy_from_slice(&5555u32.to_le_bytes());
    prps[40..47].copy_from_slice(b"segapp\0");
    append_note(&mut notes, "CORE", 3, &prps);

    let mut prstat = vec![0u8; 336];
    prstat[0..4].copy_from_slice(&11u32.to_le_bytes()); // SIGSEGV
    prstat[32..36].copy_from_slice(&5555u32.to_le_bytes());
    prstat[112 + 16 * 8..112 + 17 * 8].copy_from_slice(&0x0040_2222u64.to_le_bytes()); // rip
    append_note(&mut notes, "CORE", 1, &prstat);

    let mut nt_file = Vec::new();
    nt_file.extend_from_slice(&1u64.to_le_bytes());
    nt_file.extend_from_slice(&4096u64.to_le_bytes());
    nt_file.extend_from_slice(&0x0040_0000u64.to_le_bytes());
    nt_file.extend_from_slice(&0x0040_8000u64.to_le_bytes());
    nt_file.extend_from_slice(&0u64.to_le_bytes());
    nt_file.extend_from_slice(b"/bin/segapp\0");
    append_note(&mut notes, "CORE", 0x4649_4c45, &nt_file);

    let mut core = vec![0u8; 128];
    core[0..4].copy_from_slice(b"\x7fELF");
    core[4] = 2; // 64-bit
    core[5] = 1; // LE
    core[6] = 1;
    core[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    core[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    core[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    core[54..56].copy_from_slice(&56u16.to_le_bytes());
    core[56..58].copy_from_slice(&1u16.to_le_bytes());
    core[64..68].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    core[72..80].copy_from_slice(&128u64.to_le_bytes());
    core[96..104].copy_from_slice(&(notes.len() as u64).to_le_bytes());
    core.extend_from_slice(&notes);

    let core_path = dir.path().join("sample.core");
    std::fs::write(&core_path, &core).expect("write core");
    let core_ev = call_ev(&cr, "crashdump_inspect", json!({ "path": core_path.display().to_string() }));
    assert_eq!(core_ev.result["format"], json!("linux_elf_core"));
    assert_eq!(core_ev.result["pid"], json!(5555));
    assert_eq!(core_ev.result["process_name"], json!("segapp"));
    assert_eq!(core_ev.result["exception"]["name"], json!("SIGSEGV"));
    assert_eq!(core_ev.result["exception"]["address"], json!("0x0000000000402222"));
    assert_eq!(core_ev.result["modules"][0]["name"], json!("/bin/segapp"));

    // Error path: invalid binary rejected cleanly
    let bad_path = dir.path().join("bad.bin");
    std::fs::write(&bad_path, b"NOT_A_CRASHDUMP").expect("write bad");
    let err = call_err(&cr, "crashdump_inspect", json!({ "path": bad_path.display().to_string() }));
    assert_eq!(err.code, ErrorCode::BadInput);
}

#[test]
fn windows_observe_degrades_honestly_on_non_windows_hosts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let eng = deep_engine(dir.path());

    for action in ["status", "processes", "modules", "windows"] {
        let ev = call_ev(&eng, "windows_observe", json!({ "action": action }));
        if cfg!(windows) {
            assert_eq!(ev.result["supported"], json!(true));
        } else {
            assert_eq!(ev.result["supported"], json!(false));
            assert_eq!(ev.result["status"], json!("unsupported_host"));
            assert_eq!(ev.result["host_os"], json!(std::env::consts::OS));
            let alts = ev.result["offline_alternatives"].as_array().expect("offline_alternatives");
            assert!(alts.iter().any(|t| t == "crashdump_inspect"));
            assert!(alts.iter().any(|t| t == "triage"));
            assert!(alts.iter().any(|t| t == "vmp_dump"));
            assert!(ev.result.get("data").is_none(), "must never fabricate data on non-Windows");
        }
    }
}
