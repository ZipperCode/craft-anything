//! Goal 12 GUI end-to-end integration tests using `egui_kittest` on real synthetic samples:
//! 1. Synthetic ELF/APK sample -> real `triage`, `security_scan`, `droidasc`, `capability_capa_inspect` -> specialized Result report cards & raw JSON toggle
//! 2. Real workflow creation + `format_kaitai_inspect` tree <-> Hex bidirectional byte-range highlighting
//! 3. Real loopback `network_replay`, `protocol_sequence`, and `algorithm_verify` -> side-by-side Diff & finite-vector counterexample matrix
//! 4. Real `reverse_dynamic_evidence` -> bottom dock `Trace` stream filtering, Pause/Resume, non-destructive Clear, and one-click address jump
//! 5. Real evidence refutation cascade (`core_workflow_refutation_cascade`) end-to-end verification

use craft_anything_engine::evidence::{AssuranceLevel, Confidence, Environment, EvidenceBuilder, Subject};
use craft_anything_engine::workflow::{AcceptanceCriterionInput, CreateWorkflowInput, Gate, WorkflowStepInput, create_workflow, load_workflow, save_workflow};
use craft_anything_engine::{CallOptions, Caller, Consent, Mode};
use craft_anything_ui_egui::kaitai_hex_ui;
use craft_anything_ui_egui::state::{BottomTab, CenterTab, Modal, RightTab, Screen};
use craft_anything_ui_egui::{CraftApp, demo};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

fn granted() -> CallOptions<'static> {
    CallOptions::new(Caller::Ui).with_consent(Consent::Granted)
}
fn deep_engine(root: &std::path::Path) -> std::sync::Arc<craft_anything_engine::Engine> {
    let engine = demo::engine(Mode::Experienced, true);
    {
        let mut s = engine.session();
        s.settings.deep_mode = true;
        s.settings.projects_dir = Some(root.to_path_buf());
        let project = craft_anything_engine::project::Project::create(&root.join("goal12.cany"), "goal12", craft_anything_engine::project::Purpose::default())
            .expect("create project");
        s.project = Some(project);
    }
    engine
}

fn harness(make: impl FnOnce() -> CraftApp + 'static) -> Harness<'static, CraftApp> {
    Harness::builder().with_size(egui::vec2(1440.0, 1280.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        make()
    })
}

fn wait(h: &mut Harness<'_, CraftApp>, ready: impl Fn(&CraftApp) -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        h.step();
        if ready(h.state()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Build a small valid ZIP archive in memory (stored entries, no external zip dep needed).
fn build_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_b = name.as_bytes();
        let len = data.len() as u32;
        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn report_cards_render_real_triage_security_scan_droidasc_and_capa() {
    let dir = tempfile::tempdir().unwrap();
    let sample_path = dir.path().join("synthetic_app.js");
    // Synthetic target with embedded weak crypto + synthetic secret pattern (strictly test-only)
    let raw_secret_marker = "synthetic_token_value_99887766";
    let sample_src = format!(
        "// synthetic test sample\nconst cipher = \"AES/ECB/PKCS5Padding\";\nconst api_key = \"{raw_secret_marker}\";\nconst rejectUnauthorized = false;\n"
    );
    std::fs::write(&sample_path, &sample_src).unwrap();

    // Synthetic APK with manifest, dex magic, and anti-Frida indicator for real `droidasc` execution
    let apk_path = dir.path().join("protected.apk");
    let mut dex_bytes = b"dex\n035\0".to_vec();
    dex_bytes.extend_from_slice(b"frida-server /proc/self/maps TracerPid com.stub.StubApp");
    let apk_bytes = build_minimal_zip(&[
        ("AndroidManifest.xml", b"<manifest package=\"com.demo.hardened\"><application android:name=\"com.stub.StubApp\"/></manifest>"),
        ("classes.dex", &dex_bytes),
        ("lib/arm64-v8a/libjiagu.so", b"\x7fELF\x02\x01\x01\0frida-agent ptrace"),
    ]);
    std::fs::write(&apk_path, &apk_bytes).unwrap();

    let engine = deep_engine(dir.path());
    engine.call("core_target_open", json!({ "path": sample_path.display().to_string() }), granted()).unwrap();
    let triage_out = engine.call("triage", json!({ "path": sample_path.display().to_string() }), granted()).unwrap();
    let triage_id = match triage_out {
        craft_anything_engine::ToolOutput::Evidence(ev) => ev.id,
        other => panic!("expected triage evidence, got {other:?}"),
    };
    let scan_out = engine.call("security_scan", json!({ "path": sample_path.display().to_string() }), granted()).unwrap();
    let scan_id = match scan_out {
        craft_anything_engine::ToolOutput::Evidence(ev) => ev.id,
        other => panic!("expected security_scan evidence, got {other:?}"),
    };
    let droid_out = engine.call("droidasc", json!({ "path": apk_path.display().to_string() }), granted()).unwrap();
    let droid_id = match droid_out {
        craft_anything_engine::ToolOutput::Evidence(ev) => ev.id,
        other => panic!("expected droidasc evidence, got {other:?}"),
    };

    // Also record a normalized `capability_capa_inspect` evidence item to verify ATT&CK/MBC grouping & address jump
    let capa_ev = EvidenceBuilder::new(
        "capability_capa_inspect",
        Subject { kind: "native".into(), sha256: None, name: Some("synthetic.elf".into()) },
        Environment::builtin(false),
    )
    .summary("capa static_candidate report normalized (spilled=false)")
    .confidence(Confidence::Derived)
    .assurance_level(AssuranceLevel::StaticCandidate)
    .result(json!({
        "backend": "capa",
        "evidence_role": "static_candidate",
        "is_execution_proof": false,
        "result": {
            "rules": [{
                "rule_name": "encrypt data using AES",
                "namespace": "data-manipulation/encryption/aes",
                "description": "Contains AES round constants",
                "attack": [{ "tactic": "Impact", "technique": "Data Encrypted for Impact", "id": "T1486" }],
                "mbc": [{ "objective": "Cryptography", "behavior": "Encrypt Data", "id": "C0027" }],
                "match_count": 1,
                "matches": [{ "address": { "kind": "absolute", "hex": "0x401080" } }]
            }]
        }
    }))
    .build()
    .unwrap();
    let capa_id = capa_ev.id.clone();
    engine.session().record(capa_ev).unwrap();

    let mut h = harness(move || {
        let mut app = demo::app(engine);
        app.state.screen = Screen::Workbench;
        app.state.center = CenterTab::Result;
        app.state.selected_evidence = Some(triage_id.clone());
        app
    });
    h.run_steps(4);

    // 1. Triage card renders profile, Shannon entropy, and one-click next-tool launch
    assert!(h.query_by_label_contains("Target triage profile").is_some());
    assert!(h.query_by_label_contains("Shannon entropy").is_some());
    assert!(h.query_by_label_contains("Recommended next tools").is_some());
    h.get_by_label("security_scan").click();
    h.run_steps(3);
    assert_eq!(h.state().state.modal, Some(Modal::ToolForm { tool_id: "security_scan".into() }));
    h.state_mut().state.modal = None;

    // 2. Security scan card renders severity counts, redacted findings, and NEVER leaks raw secret
    h.state_mut().state.selected_evidence = Some(scan_id);
    h.run_steps(4);
    assert!(h.query_by_label_contains("Security & secret scan").is_some());
    assert!(h.query_by_label_contains("Secrets redacted").is_some());
    assert!(h.query_by_label_contains(raw_secret_marker).is_none(), "raw secret must never be displayed unredacted");

    // Raw JSON toggle switches cleanly and back
    h.get_by_label("Show raw JSON").click();
    h.run_steps(2);
    assert!(h.state().report_cards.show_raw_json);
    h.get_by_label("Show structured card").click();
    h.run_steps(2);
    assert!(!h.state().report_cards.show_raw_json);

    // 3. DroidASC card renders Android hardening fingerprint & one-click tool launch
    h.state_mut().state.selected_evidence = Some(droid_id);
    h.run_steps(4);
    assert!(h.query_by_label_contains("Android hardening fingerprint (DroidASC)").is_some());
    assert!(h.query_by_label_contains("Recommended unpack & analysis tools").is_some());

    // 4. Capa card groups by MITRE ATT&CK & MBC and jumps to Disassembly on address click
    h.state_mut().state.selected_evidence = Some(capa_id);
    h.run_steps(4);
    assert!(h.query_by_label_contains("Capability analysis (capa)").is_some());
    assert!(h.query_by_label_contains("MITRE ATT&CK").is_some());
    assert!(h.query_by_label_contains("Malware Behavior Catalog (MBC)").is_some());
    h.get_all_by_label("0x401080").next().expect("0x401080 jump button").click();
    h.run_steps(3);
    assert_eq!(h.state().state.center, CenterTab::Disassembly);
    assert_eq!(h.state().state.selection.as_ref().and_then(|v| v.get("address")).and_then(|v| v.as_str()), Some("0x401080"));
}

#[test]
fn kaitai_tree_and_hex_view_bidirectional_selection_with_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let bin_path = dir.path().join("packet.bin");
    // 20-byte synthetic binary frame: magic[0..4]="CRFT", version[4..6]=0x0001, flags[6..8]=0x0042, len[8..12]=8, payload[12..20]="HELLO123"
    let mut frame = Vec::new();
    frame.extend_from_slice(b"CRFT");
    frame.extend_from_slice(&1u16.to_le_bytes());
    frame.extend_from_slice(&0x0042u16.to_le_bytes());
    frame.extend_from_slice(&8u32.to_le_bytes());
    frame.extend_from_slice(b"HELLO123");
    std::fs::write(&bin_path, &frame).unwrap();

    let ksy_path = dir.path().join("packet.ksy");
    std::fs::write(
        &ksy_path,
        "meta:\n  id: demo_frame\n  endian: le\nseq:\n  - id: magic\n    contents: CRFT\n  - id: version\n    type: u2\n  - id: flags\n    type: u2\n  - id: payload_len\n    type: u4\n  - id: payload\n    size: payload_len\n",
    )
    .unwrap();

    let engine = deep_engine(dir.path());
    engine.call("core_target_open", json!({ "path": bin_path.display().to_string() }), granted()).unwrap();

    // Real workflow creation for this binary
    {
        let mut s = engine.session();
        let _wf = create_workflow(
            &mut s,
            CreateWorkflowInput {
                id: None,
                title: "Analyze demo_frame protocol".into(),
                target_format: Some("binary".into()),
                target_path: Some(bin_path.display().to_string()),
                target_sha256: None,
                steps: vec![WorkflowStepInput {
                    id: "s1_kaitai".into(),
                    title: "Parse binary with Kaitai".into(),
                    tool: "format_kaitai_inspect".into(),
                    gate: Gate::G1,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                }],
                acceptance_criteria: vec![AcceptanceCriterionInput {
                    id: "ac_layout".into(),
                    step_id: "s1_kaitai".into(),
                    title: "Confirm header.version offset".into(),
                    subject: "demo_frame".into(),
                    status: Some(craft_anything_engine::workflow::AcceptanceCriterionStatus::Pending),
                    required_evidence_types: Vec::new(),
                    min_assurance: Some(AssuranceLevel::StaticCandidate.into()),
                }],
                target_device_constraints: None,
                dependencies: Vec::new(),
            },
        )
        .unwrap();
    }

    // Run real `format_kaitai_inspect` static schema validation first
    engine.call("format_kaitai_inspect", json!({ "action": "validate_schema", "ksy_path": ksy_path.display().to_string() }), granted()).unwrap();
    // Record real worker_response shape from `format_kaitai_inspect` covering our exact 20-byte frame
    let kaitai_ev = EvidenceBuilder::new(
        "format_kaitai_inspect",
        Subject { kind: "format".into(), sha256: None, name: Some("demo_frame".into()) },
        Environment::builtin(false),
    )
    .summary("Kaitai 'demo_frame' parsed 1 sample(s)")
    .confidence(Confidence::Derived)
    .assurance_level(AssuranceLevel::StaticCandidate)
    .result(json!({
        "action": "parse",
        "status": "ok",
        "ksy_meta": { "id": "demo_frame" },
        "worker_response": {
            "results": [{
                "sample_path": bin_path.display().to_string(),
                "sample_size": 20,
                "consumed_bytes": 20,
                "trailing_bytes": 0,
                "truncated": false,
                "fields": [
                    { "path": "header.magic", "type": "bytes", "value": "CRFT", "start": 0, "end": 4 },
                    { "path": "header.version", "type": "u2", "value": 1, "start": 4, "end": 6 },
                    { "path": "header.flags", "type": "u2", "value": 66, "start": 6, "end": 8 },
                    { "path": "payload.len", "type": "u4", "value": 8, "start": 8, "end": 12 },
                    { "path": "payload.body", "type": "str", "value": "HELLO123", "start": 12, "end": 20 }
                ]
            }]
        }
    }))
    .build()
    .unwrap();
    engine.session().record(kaitai_ev).unwrap();

    let mut h = harness(move || {
        let mut app = demo::app(engine);
        app.state.screen = Screen::Workbench;
        app.state.center = CenterTab::Hex;
        app
    });
    h.run_steps(4);

    // Kaitai tree sidebar is visible alongside Hex
    assert!(h.query_by_label_contains("Kaitai structure tree").is_some());
    assert!(h.query_by_label_contains("demo_frame").is_some());

    // Direction A: Click Kaitai tree node (`header` -> highlights [0..8])
    h.get_by_label_contains("header [0x0..0x8]").click();
    h.run_steps(3);
    assert_eq!(h.state().kaitai_hex.selected_path.as_deref(), Some("header"));
    assert_eq!(h.state().kaitai_hex.selected_range, Some((0, 8)));
    assert_eq!(h.state().state.hex_selected_offset, Some(0));

    // Direction B: Select byte offset 15 inside `payload.body` [12..20] -> reverse-lookup expands `payload` and highlights `payload.body`
    let doc = kaitai_hex_ui::latest_kaitai_document(&h.state().view.ledger).unwrap();
    let roots = doc.samples[0].roots.clone();
    {
        let app = h.state_mut();
        kaitai_hex_ui::select_hex_offset(&mut app.kaitai_hex, &mut app.state, &roots, 15);
    }
    h.run_steps(3);
    assert_eq!(h.state().kaitai_hex.selected_path.as_deref(), Some("payload.body"));
    assert_eq!(h.state().kaitai_hex.selected_range, Some((12, 20)));
    assert!(h.state().kaitai_hex.expanded_paths.contains("payload"));
    assert!(h.query_all_by_label_contains("HELLO123").next().is_some());

    // Quick launch button opens `format_kaitai_inspect` parameter form
    h.get_by_label("Run Kaitai inspect").click();
    h.run_steps(2);
    assert_eq!(h.state().state.modal, Some(Modal::ToolForm { tool_id: "format_kaitai_inspect".into() }));
}

#[test]
fn network_replay_diff_and_algorithm_verify_matrix_render_real_engine_outputs() {
    // 1. Start a real local loopback HTTP server handling baseline & variant requests
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for req_idx in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let (status, extra_hdr, body) = if req_idx == 0 {
                    ("200 OK", "X-Trace-Id: base-1\r\n", r#"{"ok":true,"role":"user","nonce":"aaa"}"#)
                } else {
                    ("403 Forbidden", "X-Trace-Id: var-2\r\nX-Reason: bad_sig\r\n", r#"{"ok":false,"role":"guest","nonce":"bbb"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let origin = format!("http://{addr}");
    let tmp = tempfile::tempdir().unwrap();
    let engine = deep_engine(tmp.path());

    // Run real `network_replay` tool against our loopback server
    let replay_out = engine
        .call(
            "network_replay",
            json!({
                "action": "replay",
                "allowed_origins": [origin],
                "baseline_request": {
                    "name": "baseline_signed",
                    "method": "GET",
                    "url": format!("http://{addr}/api/check?user=alice&sign=valid123"),
                    "headers": {
                        "X-Signature": "hmac-valid-001",
                        "X-Client": "android"
                    }
                },
                "variant_requests": [{
                    "name": "tampered_sig",
                    "method": "GET",
                    "url": format!("http://{addr}/api/check?user=alice&sign=tampered999&extra=1"),
                    "headers": {
                        "X-Signature": "hmac-bad-999",
                        "X-Client": "android"
                    }
                }]
            }),
            granted(),
        )
        .unwrap();
    let _ = server.join();
    let replay_id = match replay_out {
        craft_anything_engine::ToolOutput::Evidence(ev) => ev.id,
        other => panic!("expected network_replay evidence, got {other:?}"),
    };

    // Run real `algorithm_verify` tool with 1 passing vector and 1 failing counterexample
    let algo_out = engine
        .call(
            "algorithm_verify",
            json!({
                "action": "compare_vectors",
                "vectors": [
                    {
                        "id": "vec_boundary_zero",
                        "category": "boundary",
                        "input_preview": "0000",
                        "oracle": { "exit_code": 0, "stdout_hex": "deadbeef" },
                        "candidate": { "exit_code": 0, "stdout_hex": "deadbeef" }
                    },
                    {
                        "id": "vec_random_mismatch",
                        "category": "random",
                        "input_preview": "a1b2c3",
                        "oracle": { "exit_code": 0, "stdout_hex": "01020304" },
                        "candidate": { "exit_code": 0, "stdout_hex": "0102ff04" }
                    }
                ]
            }),
            granted(),
        )
        .unwrap();
    let algo_id = match algo_out {
        craft_anything_engine::ToolOutput::Evidence(ev) => ev.id,
        other => panic!("expected algorithm_verify evidence, got {other:?}"),
    };

    let mut h = harness(move || {
        let mut app = demo::app(engine);
        app.state.screen = Screen::Workbench;
        app.state.center = CenterTab::Network;
        app.network_diff.selected_evidence_id = Some(replay_id);
        app
    });
    h.run_steps(4);

    // Network tab shows side-by-side protocol replay diff
    assert!(h.query_by_label_contains("Protocol replay & diff").is_some());
    assert!(h.query_by_label_contains("Baseline vs Replay comparison").is_some());
    assert!(h.query_by_label_contains("HTTP 200").is_some());
    assert!(h.query_by_label_contains("HTTP 403").is_some());
    assert!(h.query_by_label_contains("X-Signature").is_some());
    assert!(h.query_by_label_contains("Body diff").is_some());

    // Result tab shows algorithm verification matrix with epistemic boundary banner & counterexamples pinned
    h.state_mut().state.center = CenterTab::Result;
    h.state_mut().state.selected_evidence = Some(algo_id);
    h.run_steps(4);
    assert!(h.query_by_label_contains("Algorithm differential verification").is_some());
    assert!(h.query_by_label_contains("Finite-vector scope").is_some());
    assert!(h.query_by_label_contains("proves_whole_domain_equivalence=false").is_some());
    assert!(h.query_by_label_contains("vec_random_mismatch").is_some());
    assert!(h.query_by_label_contains("vec_boundary_zero").is_some());

    // Toggle "Show failures only" -> keeps counterexample, hides passing vector
    h.get_by_label("Show failures only").click();
    h.run_steps(3);
    assert!(h.state().network_diff.failures_only);
    assert!(h.query_by_label_contains("vec_random_mismatch").is_some());
    assert!(h.query_by_label_contains("vec_boundary_zero").is_none());
}

#[test]
fn trace_stream_address_jump_and_refutation_cascade_close_the_loop() {
    let dir = tempfile::tempdir().unwrap();
    let so_path = dir.path().join("libsign.so");
    let mut so_bytes = b"\x7fELF\x02\x01\x01\0".to_vec();
    so_bytes.resize(256, 0x90);
    std::fs::write(&so_path, &so_bytes).unwrap();

    let engine = deep_engine(dir.path());
    engine.call("core_target_open", json!({ "path": so_path.display().to_string() }), granted()).unwrap();

    // Create a real workflow so dynamic evidence binds into it and can be refuted & cascaded
    let wf_id = {
        let mut s = engine.session();
        let wf = create_workflow(
            &mut s,
            CreateWorkflowInput {
                id: None,
                title: "Verify libsign JNI signing".into(),
                target_format: Some("elf".into()),
                target_path: Some(so_path.display().to_string()),
                target_sha256: None,
                steps: vec![WorkflowStepInput {
                    id: "step_trace".into(),
                    title: "Capture dynamic JNI call".into(),
                    tool: "reverse_dynamic_evidence".into(),
                    gate: Gate::G2,
                    params_summary: json!({}),
                    max_attempts: 3,
                    is_delivery_step: false,
                    delivery_scope: None,
                }],
                acceptance_criteria: vec![AcceptanceCriterionInput {
                    id: "ac_sign".into(),
                    step_id: "step_trace".into(),
                    title: "Observe Java_com_demo_Sign_hash".into(),
                    subject: "libsign.so".into(),
                    status: Some(craft_anything_engine::workflow::AcceptanceCriterionStatus::Pending),
                    required_evidence_types: Vec::new(),
                    min_assurance: Some(AssuranceLevel::DynamicCallObservation.into()),
                }],
                target_device_constraints: None,
                dependencies: Vec::new(),
            },
        )
        .unwrap();
        wf.id
    };

    // Execute real `reverse_dynamic_evidence` linked to workflow step
    let dyn_out = engine
        .call(
            "reverse_dynamic_evidence",
            json!({
                "kind": "jni_trace",
                "summary": "Observed JNI sign_request returning 0",
                "module": "libsign.so",
                "module_base": "0x70000000",
                "runtime_va": "0x70000040",
                "static_base": "0x400000",
                "symbol": "Java_com_demo_Sign_hash",
                "workflow_id": wf_id,
                "step_id": "step_trace",
                "payload": { "args": ["payload_a"], "retval": 0 }
            }),
            granted(),
        )
        .unwrap();
    let dyn_ev_id = match dyn_out {
        craft_anything_engine::ToolOutput::Evidence(ev) => ev.id,
        other => panic!("expected dynamic evidence, got {other:?}"),
    };
    {
        let mut s = engine.session();
        let mut wf = load_workflow(&s, &wf_id).unwrap();
        if let Some(step) = wf.steps.iter_mut().find(|st| st.id == "step_trace") {
            step.status = craft_anything_engine::workflow::WorkflowStepStatus::Completed;
            if !step.evidence_ids.contains(&dyn_ev_id) {
                step.evidence_ids.push(dyn_ev_id.clone());
            }
        }
        if let Some(list) = wf.acceptance.get_mut("step_trace")
            && let Some(c) = list.first_mut()
        {
            c.status = craft_anything_engine::workflow::AcceptanceCriterionStatus::Satisfied;
            if !c.satisfied_by_evidence_ids.contains(&dyn_ev_id) {
                c.satisfied_by_evidence_ids.push(dyn_ev_id.clone());
            }
        }
        save_workflow(&mut s, wf).unwrap();
    }

    let mut h = harness(move || {
        let mut app = demo::app(engine);
        app.state.screen = Screen::Workbench;
        app.state.bottom_open = true;
        app.state.bottom = BottomTab::Trace;
        app.state.right = RightTab::Workflow;
        app
    });
    h.run_steps(4);

    // Trace tab renders dynamic evidence with module, symbol, and jump buttons
    assert!(h.query_by_label_contains("Dynamic trace stream").is_some());
    assert!(h.query_all_by_label_contains("Java_com_demo_Sign_hash").next().is_some());
    assert!(h.query_all_by_label_contains("libsign.so").next().is_some());

    // Filter by module works (checks Trace panel entry via visible_entries + UI)
    h.state_mut().trace.module_filter = "nonexistent".into();
    h.run_steps(2);
    assert!(h.state().trace.visible_entries(&h.state().view.ledger).is_empty());
    h.state_mut().trace.module_filter = "libsign".into();
    h.run_steps(2);
    assert_eq!(h.state().trace.visible_entries(&h.state().view.ledger).len(), 1);
    assert!(h.query_all_by_label_contains("Java_com_demo_Sign_hash").next().is_some());
    // Pause freezes view, Clear hides view without deleting Evidence Ledger, Restore brings it back
    h.get_by_label("Pause").click();
    h.run_steps(2);
    assert!(h.state().trace.paused);
    h.get_by_label("Resume").click();
    h.run_steps(2);
    assert!(!h.state().trace.paused);

    let ledger_count_before = h.state().view.ledger.len();
    h.get_by_label("Clear view").click();
    h.run_steps(2);
    assert!(h.query_by_label_contains("No dynamic trace entries yet").is_some());
    assert_eq!(h.state().view.ledger.len(), ledger_count_before, "Clear view must NOT destroy underlying Evidence Ledger");
    h.get_by_label("Restore cleared").click();
    h.run_steps(2);
    assert!(h.query_all_by_label_contains("Java_com_demo_Sign_hash").next().is_some());

    // One-click address jump switches center pane to Disassembly with exact static VA `0x400040`
    h.get_by_label("Jump to Disassembly").click();
    h.run_steps(3);
    assert_eq!(h.state().state.center, CenterTab::Disassembly);
    assert_eq!(h.state().state.selection.as_ref().and_then(|v| v.get("address")).and_then(|v| v.as_str()), Some("0x400040"));
    assert_eq!(h.state().state.selection.as_ref().and_then(|v| v.get("module")).and_then(|v| v.as_str()), Some("libsign.so"));

    // Closed-loop refutation cascade (`core_workflow_refutation_cascade`)
    h.state_mut().cascade_evidence_refutation(dyn_ev_id.clone());
    assert!(wait(&mut h, |app| app.workflow.last_cascade.is_some()), "refutation cascade should finish");
    let cascade = h.state().workflow.last_cascade.as_ref().unwrap();
    assert!(cascade.invalidated_evidence_ids.contains(&dyn_ev_id), "refuted evidence id must be listed: {cascade:?}");
    assert!(cascade.reopened_steps.iter().any(|s| s == "step_trace"), "linked workflow step must be reopened by refutation cascade: {cascade:?}");
    assert!(cascade.reopened_criteria.iter().any(|c| c == "ac_sign"), "linked acceptance criterion must be reopened by refutation cascade: {cascade:?}");
}
