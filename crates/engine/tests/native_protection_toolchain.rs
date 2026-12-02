//! Offline deterministic integration tests for Goal 6:
//! Native / IDA 4-layer / Native MCP Session / r2_inspect / LIEF / SoFixer / capa /
//! VMPDump / Mergen & NoVmp / Triton / Instruction Trace / Native Recover / Deobfuscate.
//!
//! Runs completely offline without requiring live Windows x64dbg, live IDA Pro, or live Ghidra.

use craft_anything_engine::tools::ida_mcp_tools::{compute_supplied_locate, resolve_r2_selector, validate_r2_raw_keys};
use craft_anything_engine::tools::native_recover_tools::{ProofMode, RecoveredCandidateKind, VerificationInput, classify_verification_conclusion};
use craft_anything_engine::tools::triton_trace_tools::{
    TraceEngine, TritonArch, TritonReplayHandoffInput, build_triton_replay_handoff, validate_trace_content,
};
use craft_anything_engine::{CallOptions, Caller, Consent, Effects, Engine, Session, clean_room};
use craft_anything_engines::capabilities::{CapabilityProbeContext, LayerState, ReadinessStage};
use craft_anything_engines::ida::{
    IdaDatabaseFormat, IdaDatabaseLayerStatus, IdaEffectiveMode, IdaGuiLayerStatus, IdaLicenseStatus, IdaMcpBridgeLayerStatus, IdaPythonProbeAttempt,
    compose_four_layer_status, summarize_idalib_attempts,
};
use craft_anything_engines::mcp_client::{
    ManagedNativeMcpSession, NativeMcpBackend, Transport, X64DBG_REMOTE_ZMQ_WARNING, discover_native_mcp_backend, normalize_x64dbg_host_path,
};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::runtime_env::ManagedEnv;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const GOAL6_TOOLS: &[&str] = &[
    "ida_inspect",
    "native_mcp_session",
    "r2_inspect",
    "elf_lief_inspect",
    "so_dump_repair",
    "capability_capa_inspect",
    "vmp_dump",
    "native_devirtualize",
    "triton_analyze",
    "instruction_trace",
    "native_recover",
    "deobfuscate_run",
];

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

fn call_ok(engine: &Engine, tool: &str, params: Value) -> Value {
    let opts = CallOptions::new(Caller::Cli).with_consent(Consent::Granted);
    match engine.call(tool, params, opts) {
        Ok(craft_anything_engine::ToolOutput::Evidence(ev)) => ev.result,
        Ok(craft_anything_engine::ToolOutput::Value(v)) => v,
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

/// Build a valid minimal AMD64 PE32+ image (1024 bytes) for offline PE/VMP validation tests.
fn build_synthetic_pe64(image_base: u64, size_of_image: u32, entry_rva: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    buf[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    buf[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    buf[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes()); // OptionalHeader size
    buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    buf[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes()); // AddressOfEntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes()); // ImageBase
    buf[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes()); // SizeOfImage
    buf
}

// ---------------------------------------------------------------------------
// 1. Clean Room & Consent Gate Boundary Tests
// ---------------------------------------------------------------------------

#[test]
fn all_goal6_tools_are_registered_deep_only_and_declare_honest_effects() {
    let tmp = tempfile::tempdir().unwrap();
    let cr_eng = clean_room_engine(tmp.path());
    let deep_eng = deep_engine(tmp.path());

    for &tool_id in GOAL6_TOOLS {
        assert!(!clean_room::allows(tool_id), "Goal 6 tool {tool_id} must NOT be allowed in Clean Room");
        let spec = deep_eng.registry().get(tool_id).unwrap_or_else(|| panic!("Goal 6 tool {tool_id} must be registered"));
        assert!(spec.effects.contains(Effects::MUTATES_SESSION));

        // Calling in Clean Room must be refused with clean_room reason.
        let err = call_err(&cr_eng, tool_id, json!({"action": "status"}));
        assert!(clean_room::is_refusal(&err), "expected Clean Room refusal for {tool_id}, got {err:?}");
    }

    // Execution/dump/devirtualize/symbolic/deobfuscate tools MUST declare EXECUTES_FOREIGN_CODE so consent gate applies.
    for &gated in &[
        "ida_inspect",
        "native_mcp_session",
        "so_dump_repair",
        "vmp_dump",
        "native_devirtualize",
        "triton_analyze",
        "instruction_trace",
        "native_recover",
        "deobfuscate_run",
    ] {
        let spec = deep_eng.registry().get(gated).unwrap();
        assert!(spec.effects.needs_consent(), "{gated} must require consent via EXECUTES_FOREIGN_CODE");
        // Calling without consent under Agent caller must be blocked before execution.
        let res = deep_eng.call(gated, json!({"action": "status"}), CallOptions::new(Caller::Agent));
        assert!(res.is_err(), "{gated} must require explicit consent when Consent::Ask is active");
    }
}

// ---------------------------------------------------------------------------
// 2. IDA Four-Layer Backend Independent Detection Matrix
// ---------------------------------------------------------------------------

#[test]
fn ida_four_layer_matrix_never_conflates_absent_bridge_with_absent_ida() {
    let gui_present = IdaGuiLayerStatus {
        installed: true,
        install_dir: Some("/Applications/IDA Pro 9.1.app/Contents/MacOS".into()),
        gui_binary: Some("/Applications/IDA Pro 9.1.app/Contents/MacOS/ida64".into()),
        headless_binary: Some("/Applications/IDA Pro 9.1.app/Contents/MacOS/idat64".into()),
        source: Some("env:IDADIR".into()),
        diagnostic: "IDA GUI found".into(),
    };
    let idalib_ready = summarize_idalib_attempts(vec![IdaPythonProbeAttempt {
        python_path: "/opt/craft/venv/bin/python3".into(),
        source: "store_venv".into(),
        python_version: Some("3.12.6".into()),
        startup_ok: true,
        startup_error: None,
        idapro_import_ok: true,
        idapro_error: None,
        ida_domain_import_ok: true,
        ida_domain_error: None,
        license_status: IdaLicenseStatus::Ok,
        license_diagnostic: None,
        timed_out: false,
        ready: true,
    }]);
    let db_present = IdaDatabaseLayerStatus {
        present: true,
        database_path: Some("/tmp/sample.i64".into()),
        format: Some(IdaDatabaseFormat::I64),
        size_bytes: Some(8192),
        is_direct_database_target: true,
        diagnostic: "local .i64 present".into(),
    };
    let bridge_absent = IdaMcpBridgeLayerStatus {
        optional: true,
        installed: false,
        configured: false,
        binary_path: None,
        endpoint: None,
        diagnostic: "optional MCP bridge absent".into(),
    };

    // Case A: GUI + idalib + DB present, MCP bridge absent -> IDA is available and headless-ready!
    let full_no_bridge = compose_four_layer_status(gui_present.clone(), idalib_ready, db_present.clone(), bridge_absent.clone());
    assert!(full_no_bridge.any_backend_available);
    assert!(full_no_bridge.headless_execution_ready);
    assert_eq!(full_no_bridge.effective_mode, IdaEffectiveMode::IdalibHeadless);
    assert!(full_no_bridge.bridge_absent_note.as_deref().unwrap().contains("does NOT indicate IDA is missing"));

    // Case B: GUI installed + DB present, idalib failed on missing ida_domain, bridge absent -> GuiInstalledOnly.
    let idalib_missing_domain = summarize_idalib_attempts(vec![IdaPythonProbeAttempt {
        python_path: "/usr/bin/python3".into(),
        source: "path:python3".into(),
        python_version: Some("3.11.8".into()),
        startup_ok: true,
        startup_error: None,
        idapro_import_ok: true,
        idapro_error: None,
        ida_domain_import_ok: false,
        ida_domain_error: Some("ModuleNotFoundError: No module named 'ida_domain'".into()),
        license_status: IdaLicenseStatus::Ok,
        license_diagnostic: None,
        timed_out: false,
        ready: false,
    }]);
    let gui_only = compose_four_layer_status(gui_present, idalib_missing_domain, db_present, bridge_absent);
    assert!(gui_only.any_backend_available);
    assert!(!gui_only.headless_execution_ready);
    assert_eq!(gui_only.effective_mode, IdaEffectiveMode::GuiInstalledOnly);
    assert!(gui_only.idalib_runtime.idapro_import_ok);
    assert!(!gui_only.idalib_runtime.ida_domain_import_ok);

    // End-to-end tool call: `ida_inspect` status & missing backend diagnostic with local .i64 file.
    let tmp = tempfile::tempdir().unwrap();
    let db_file = tmp.path().join("demo.i64");
    std::fs::write(&db_file, b"IDA64_TEST").unwrap();
    let eng = deep_engine(tmp.path());

    let st = call_ok(&eng, "ida_inspect", json!({"action": "status", "path": db_file.display().to_string(), "skip_idalib_probe": true}));
    assert_eq!(st["layers"]["local_database"]["present"], true);
    assert_eq!(st["layers"]["local_database"]["format"], "i64");
    assert_eq!(st["layers"]["mcp_bridge"]["configured"], false);
    assert!(st["layers"]["bridge_absent_note"].is_string());

    let err =
        call_err(&eng, "ida_inspect", json!({"action": "decompile", "path": db_file.display().to_string(), "target": "0x401000", "skip_idalib_probe": true}));
    assert_eq!(err.code, ErrorCode::EngineMissing);
    assert!(err.details.as_ref().and_then(|d| d.get("layers")).is_some());
}

// ---------------------------------------------------------------------------
// 3. native_mcp_session: 64-bit unsigned locate, 5-layer state, x64dbg advisory & friendly detach
// ---------------------------------------------------------------------------

struct MockMcpTransport;
impl Transport for MockMcpTransport {
    fn notify(&mut self, _msg: &Value) -> Result<(), ToolError> {
        Ok(())
    }
    fn request(&mut self, msg: &Value, id: u64, _deadline: Instant, _cancelled: &dyn Fn() -> bool) -> Result<Value, ToolError> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or_default();
        let result = match method {
            "initialize" => json!({"protocolVersion": "2025-06-18", "capabilities": {}}),
            "tools/list" => json!({"tools": [{"name": "get_registers", "inputSchema": {"type": "object"}}]}),
            "tools/call" => json!({"content": [{"type": "text", "text": "rax=0x1337"}]}),
            _ => json!({}),
        };
        Ok(json!({"jsonrpc": "2.0", "id": id, "result": result}))
    }
}

#[test]
fn native_mcp_session_locate_checked_u64_and_five_layer_lifecycle() {
    // Valid high-bit 64-bit unsigned arithmetic (> 2^53)
    let proj = compute_supplied_locate(
        Some("libtarget.so"),
        &json!("0x7fff_8000_0001_2340".replace('_', "")),
        &json!("0x7fff_8000_0000_0000".replace('_', "")),
        Some(&json!("0x0000000140000000")),
    )
    .unwrap();
    assert_eq!(proj.rva, "0x12340");
    assert_eq!(proj.static_address.as_deref(), Some("0x140012340"));
    assert_eq!(proj.locator, "libtarget.so+0x12340 -> static:0x140012340");
    assert_eq!(proj.source, "supplied");
    assert!(!proj.evidence_verified);
    assert!(!proj.is_file_offset);

    // Subtraction underflow rejected
    let underflow = compute_supplied_locate(Some("m"), &json!("0x1000"), &json!("0x2000"), None).unwrap_err();
    assert_eq!(underflow.code, ErrorCode::BadInput);
    assert_eq!(underflow.details.as_ref().unwrap()["reason"], "underflow");

    // Addition overflow rejected (static_base + RVA > u64::MAX)
    let overflow =
        compute_supplied_locate(Some("m"), &json!("0x1000000000000010"), &json!("0x1000000000000000"), Some(&json!("0xfffffffffffffff8"))).unwrap_err();
    assert_eq!(overflow.code, ErrorCode::BadInput);
    assert_eq!(overflow.details.as_ref().unwrap()["reason"], "overflow");

    // Signed negative address rejected
    let neg = compute_supplied_locate(Some("m"), &json!("-0x10"), &json!("0x1000"), None).unwrap_err();
    assert_eq!(neg.code, ErrorCode::BadInput);

    // Tool-level call through Engine
    let tmp = tempfile::tempdir().unwrap();
    let eng = deep_engine(tmp.path());
    let res = call_ok(
        &eng,
        "native_mcp_session",
        json!({
            "action": "locate",
            "module": "app.exe",
            "runtime_address": "0x7ff612345678",
            "module_base": "0x7ff612340000",
            "static_base": "0x140000000"
        }),
    );
    assert_eq!(res["mapping"]["locator"], "app.exe+0x5678 -> static:0x140005678");
    assert_eq!(res["mapping"]["source"], "supplied");
    assert_eq!(res["mapping"]["evidence_verified"], false);

    // x64dbg remote ZeroMQ warning & Windows host path preservation
    assert_eq!(normalize_x64dbg_host_path(r"C:/Users/lab/target.exe").unwrap(), r"C:\Users\lab\target.exe");
    assert!(normalize_x64dbg_host_path("/tmp/target.exe").is_err());

    struct NoOverrides;
    impl craft_anything_engines::ToolPathLookup for NoOverrides {
        fn override_for(&self, _id: &str) -> Option<PathBuf> {
            None
        }
    }
    let probe_ctx = CapabilityProbeContext {
        os: "macos",
        arch: "aarch64",
        store_dir: tmp.path(),
        overrides: &NoOverrides,
        managed_env: &ManagedEnv::default(),
        process_env: &BTreeMap::new(),
        workspace_dir: None,
        only_configured: true,
        runtime_observations: BTreeMap::new(),
    };
    let x64_disc = discover_native_mcp_backend(NativeMcpBackend::X64dbgMcp, &probe_ctx, Some("tcp://10.0.0.5:31337"), true, None);
    assert!(x64_disc.remote_mode);
    assert!(x64_disc.security_advisories.iter().any(|s| s == X64DBG_REMOTE_ZMQ_WARNING));

    // 5-layer progression + friendly detach (host debugger & target preserved)
    let mut sess = ManagedNativeMcpSession::from_transport(
        NativeMcpBackend::X64dbgMcp,
        Box::new(MockMcpTransport),
        Some("http://127.0.0.1:9999/mcp".into()),
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(sess.stage(), ReadinessStage::TransportConnected);
    sess.mark_target_matched(r"C:\lab\sample.exe", true);
    assert_eq!(sess.stage(), ReadinessStage::TargetMatched);
    let _ = sess.call_tool("get_registers", json!({}), Duration::from_secs(5), &|| false).unwrap();
    assert_eq!(sess.stage(), ReadinessStage::ExecutedVerified);
    assert_eq!(sess.layers.executed_verified, LayerState::Verified);

    let disc_report = sess.disconnect_friendly();
    assert!(disc_report.disconnected);
    assert!(disc_report.host_debugger_preserved);
    assert!(disc_report.target_process_preserved);
    assert_eq!(sess.layers.transport_connected, LayerState::False);
}

// ---------------------------------------------------------------------------
// 4. r2_inspect: reject unknown aliases & echo reference_defaulted
// ---------------------------------------------------------------------------

#[test]
fn r2_inspect_rejects_unknown_aliases_and_tracks_defaulted_reference() {
    let tmp = tempfile::tempdir().unwrap();
    let sample = tmp.path().join("bin.elf");
    std::fs::write(&sample, b"\x7fELF").unwrap();
    let eng = deep_engine(tmp.path());

    // Reject `function` alias with structured error
    let err = call_err(&eng, "r2_inspect", json!({"action": "disasm", "path": sample.display().to_string(), "function": "main"}));
    assert_eq!(err.code, ErrorCode::BadInput);
    let details = err.details.as_ref().unwrap();
    assert_eq!(details["reason"], "unknown_parameter_alias");
    assert!(details["rejected_aliases"].as_array().unwrap().iter().any(|v| v == "function"));
    assert_eq!(details["allowed_selectors"], json!(["symbol", "address", "target"]));

    // Direct validation check for other aliases (`func`, `fn`, `addr`)
    assert!(validate_r2_raw_keys(&json!({"action": "disasm", "path": "x", "func": "main"})).is_err());
    assert!(validate_r2_raw_keys(&json!({"action": "disasm", "path": "x", "addr": "0x1000"})).is_err());

    // Omitted selector on disasm defaults to `entry0` with `reference_defaulted: true`
    let p_default: craft_anything_engine::tools::ida_mcp_tools::R2InspectParams =
        serde_json::from_value(json!({"action": "disasm", "path": sample.display().to_string()})).unwrap();
    let sel = resolve_r2_selector(&p_default).unwrap();
    assert_eq!(sel.reference.as_deref(), Some("entry0"));
    assert_eq!(sel.target.as_deref(), Some("entry0"));
    assert!(sel.reference_defaulted);

    // Explicit `target` does NOT set `reference_defaulted`
    let p_explicit: craft_anything_engine::tools::ida_mcp_tools::R2InspectParams =
        serde_json::from_value(json!({"action": "disasm", "path": sample.display().to_string(), "target": "sym.main"})).unwrap();
    let sel2 = resolve_r2_selector(&p_explicit).unwrap();
    assert_eq!(sel2.reference.as_deref(), Some("sym.main"));
    assert_eq!(sel2.target.as_deref(), Some("sym.main"));
    assert!(!sel2.reference_defaulted);

    // `xrefs` requires a selector and must NOT default to `entry0`
    let p_xrefs: craft_anything_engine::tools::ida_mcp_tools::R2InspectParams =
        serde_json::from_value(json!({"action": "xrefs", "path": sample.display().to_string()})).unwrap();
    assert!(resolve_r2_selector(&p_xrefs).is_err());

    // Missing radare2 binary still echoes reference_defaulted cleanly in details
    let miss = call_err(&eng, "r2_inspect", json!({"action": "disasm", "path": sample.display().to_string()}));
    assert_eq!(miss.code, ErrorCode::EngineMissing);
    assert_eq!(miss.details.as_ref().unwrap()["reference"], "entry0");
    assert_eq!(miss.details.as_ref().unwrap()["reference_defaulted"], true);
}

// ---------------------------------------------------------------------------
// 5. vmp_dump & native_devirtualize gates and platform boundaries
// ---------------------------------------------------------------------------

#[test]
fn vmp_dump_requires_observed_oep_and_reports_non_windows_honestly() {
    let tmp = tempfile::tempdir().unwrap();
    let pe_path = tmp.path().join("packed.exe");
    std::fs::write(&pe_path, build_synthetic_pe64(0x140000000, 0x20000, 0x1000)).unwrap();
    let eng = deep_engine(tmp.path());

    // Missing observed_oep -> rejected immediately
    let err_missing = call_err(&eng, "vmp_dump", json!({"action": "dump", "pid": 1234, "module_path": pe_path.display().to_string()}));
    assert_eq!(err_missing.code, ErrorCode::BadInput);
    assert_eq!(err_missing.details.as_ref().unwrap()["reason"], "observed_oep_required");

    // observed_oep: false -> rejected immediately
    let err_false = call_err(&eng, "vmp_dump", json!({"action": "dump", "pid": 1234, "module_path": pe_path.display().to_string(), "observed_oep": false}));
    assert_eq!(err_false.code, ErrorCode::BadInput);

    // Status always reports scope limitation & honest platform support
    let st = call_ok(&eng, "vmp_dump", json!({"action": "status"}));
    assert!(st["scope_limitation"].as_str().unwrap().contains("do NOT recover virtualized"));
    if cfg!(not(all(target_os = "windows", target_arch = "x86_64"))) {
        assert_eq!(st["supported"], false);
        assert_eq!(st["available"], false);
        let err_os = call_err(&eng, "vmp_dump", json!({"action": "dump", "pid": 1234, "module_path": pe_path.display().to_string(), "observed_oep": true}));
        assert_eq!(err_os.code, ErrorCode::FeatureMissing);
    }
}

#[test]
fn native_devirtualize_validates_mergen_and_novmp_coordinates_and_platform() {
    let tmp = tempfile::tempdir().unwrap();
    let pe_path = tmp.path().join("target64.exe");
    std::fs::write(&pe_path, build_synthetic_pe64(0x140000000, 0x20000, 0x1000)).unwrap();
    let eng = deep_engine(tmp.path());

    let st = call_ok(&eng, "native_devirtualize", json!({"action": "status"}));
    assert!(st["mergen"]["scope_limitations"].as_array().unwrap().iter().any(|v| v.as_str().unwrap().contains("Self-modifying code")));
    assert!(st["novmp"]["scope_limitations"].as_array().unwrap().iter().any(|v| v.as_str().unwrap().contains("3.0-3.5")));

    // Mergen missing start_address -> rejected
    let e1 = call_err(&eng, "native_devirtualize", json!({"action": "lift", "backend": "mergen", "path": pe_path.display().to_string()}));
    assert_eq!(e1.code, ErrorCode::BadInput);
    assert!(e1.message.contains("start_address"));

    // Mergen passed RVA instead of VA -> rejected with conversion hint
    let e2 =
        call_err(&eng, "native_devirtualize", json!({"action": "lift", "backend": "mergen", "path": pe_path.display().to_string(), "start_address": "0x1000"}));
    assert_eq!(e2.code, ErrorCode::BadInput);
    assert!(e2.message.contains("Virtual Address"));

    // NoVmp missing vms -> rejected
    let e3 = call_err(&eng, "native_devirtualize", json!({"action": "lift", "backend": "novmp", "path": pe_path.display().to_string()}));
    assert_eq!(e3.code, ErrorCode::BadInput);
    assert!(e3.message.contains("vms"));

    // NoVmp passed VA instead of RVA -> rejected
    let e4 =
        call_err(&eng, "native_devirtualize", json!({"action": "lift", "backend": "novmp", "path": pe_path.display().to_string(), "vms": ["0x140001000"]}));
    assert_eq!(e4.code, ErrorCode::BadInput);
    assert!(e4.message.contains("RVA"));

    // Valid NoVmp RVA on non-Windows host without custom binary -> reports WrongOs / EngineMissing honestly
    let e5 = call_err(&eng, "native_devirtualize", json!({"action": "lift", "backend": "novmp", "path": pe_path.display().to_string(), "vms": ["0x1000"]}));
    assert!(matches!(e5.code, ErrorCode::FeatureMissing | ErrorCode::EngineMissing));
}

// ---------------------------------------------------------------------------
// 6. triton_analyze, instruction_trace, native_recover boundaries & verification tiers
// ---------------------------------------------------------------------------

#[test]
fn triton_trace_and_native_recover_enforce_budgets_no_fake_seeds_and_proof_tiers() {
    let tmp = tempfile::tempdir().unwrap();
    let eng = deep_engine(tmp.path());

    // Triton: valid Salwan trace parses cleanly; malformed lines & over-budget traces rejected
    let valid_salwan = "r:rax=0x10 rbx=0x20\nmr:0x7fff0000:8:0x1122334455667788\ni:0x401000:3:4801d8:add rax, rbx\n";
    assert_eq!(validate_trace_content(valid_salwan, 100, 4096).unwrap(), 1);
    assert!(validate_trace_content("bad_prefix:123", 100, 4096).is_err());

    // Triton replay rejects missing output
    let e_no_out = call_err(&eng, "triton_analyze", json!({"action": "replay", "trace": valid_salwan}));
    assert_eq!(e_no_out.code, ErrorCode::BadInput);

    // Triton replay rejects symbolic register with neither `seed` nor `initial_registers` (no fabricated zero seed!)
    let e_no_seed = call_err(
        &eng,
        "triton_analyze",
        json!({
            "action": "replay",
            "trace": valid_salwan,
            "symbolic_registers": [{"name": "rdi"}],
            "output": {"kind": "register", "target": "rax"}
        }),
    );
    assert_eq!(e_no_seed.code, ErrorCode::BadInput);
    assert!(e_no_seed.message.contains("zero seeds are never fabricated"));

    // Triton replay rejects max_instructions > 200,000
    let e_cap = call_err(
        &eng,
        "triton_analyze",
        json!({
            "action": "replay",
            "trace": valid_salwan,
            "output": {"kind": "register", "target": "rax"},
            "bounds": {"max_instructions": 250000}
        }),
    );
    assert_eq!(e_cap.code, ErrorCode::BadInput);

    // instruction_trace: requires explicit target AND address range, enforces QBDI 32-bit scalar check
    let e_no_tgt = call_err(&eng, "instruction_trace", json!({"action": "capture", "module": "libfoo.so"}));
    assert_eq!(e_no_tgt.code, ErrorCode::BadInput);
    let e_no_rng = call_err(&eng, "instruction_trace", json!({"action": "capture", "pid": 42}));
    assert_eq!(e_no_rng.code, ErrorCode::BadInput);
    let e_bad_rng = call_err(&eng, "instruction_trace", json!({"action": "capture", "pid": 42, "range": {"start": "0x2000", "end": "0x1000"}}));
    assert_eq!(e_bad_rng.code, ErrorCode::BadInput);
    let e_qbdi_32 = call_err(
        &eng,
        "instruction_trace",
        json!({
            "action": "capture",
            "pid": 42,
            "arch": "arm32",
            "module": "libfoo.so",
            "function": "sign",
            "engine": "qbdi",
            "signature": {"return_type": "uint64", "arg_types": ["uint32"]}
        }),
    );
    assert_eq!(e_qbdi_32.code, ErrorCode::BadInput);
    assert!(e_qbdi_32.message.contains("64-bit"));

    // instruction_trace -> Triton handoff validity rules
    let h_ok = build_triton_replay_handoff(&TritonReplayHandoffInput {
        trace_path: "/tmp/t.salwan",
        arch: TritonArch::X86_64,
        thumb: None,
        instruction_count: 120,
        engine: TraceEngine::Qbdi,
        memory_complete: true,
        normal_completion: true,
        truncated: false,
        completion_reason: "function_return",
    });
    assert_eq!(h_ok["valid"], true);
    assert_eq!(h_ok["tool"], "triton_analyze");
    assert_eq!(h_ok["params"]["output"]["target"], "rax");

    let h_stalker = build_triton_replay_handoff(&TritonReplayHandoffInput {
        trace_path: "/tmp/t.jsonl",
        arch: TritonArch::Aarch64,
        thumb: None,
        instruction_count: 120,
        engine: TraceEngine::Stalker,
        memory_complete: false,
        normal_completion: true,
        truncated: false,
        completion_reason: "function_return",
    });
    assert_eq!(h_stalker["valid"], false);
    assert!(h_stalker["notice"].as_str().unwrap().contains("Stalker"));

    // native_recover: rejects missing symbolic seed, rejects out-of-range seed, rejects blank merge predicate
    let snap_no_seed = json!({
        "arch": "x86_64",
        "entry": "0x401000",
        "stop_addresses": ["0x401010"],
        "registers": {"rsp": "0x7fff0000"},
        "segments": [{"address": "0x401000", "bytes": "4889f8c3"}],
        "symbolic_inputs": [{"kind": "register", "name": "rdi"}],
        "output": {"kind": "register", "target": "rax"}
    });
    let e_rec_seed = call_err(&eng, "native_recover", json!({"action": "explore", "snapshot": snap_no_seed}));
    assert_eq!(e_rec_seed.code, ErrorCode::BadInput);
    assert!(e_rec_seed.message.contains("seed"));

    let e_merge_blank = call_err(
        &eng,
        "native_recover",
        json!({
            "action": "merge",
            "paths": [{"predicate": "   ", "output_ast": "x"}],
            "merge_inputs": [{"name": "x", "size_bits": 32}]
        }),
    );
    assert_eq!(e_merge_blank.code, ErrorCode::BadInput);

    // native_recover verify rejects `smt_formal` on raw `llvm_ir`
    let snap_ok = json!({
        "arch": "x86_64",
        "entry": "0x401000",
        "stop_addresses": ["0x401010"],
        "registers": {"rsp": "0x7fff0000"},
        "segments": [{"address": "0x401000", "bytes": "4889f8c3"}],
        "symbolic_inputs": [{"kind": "register", "name": "rdi", "seed": "0x2a"}],
        "output": {"kind": "register", "target": "rax"}
    });
    let e_llvm_smt = call_err(
        &eng,
        "native_recover",
        json!({
            "action": "verify",
            "snapshot": snap_ok,
            "proof_mode": "smt_formal",
            "recovered": {
                "kind": "llvm_ir",
                "llvm_ir": "define i64 @f(i64 %x) { ret i64 %x }",
                "inputs": [{"name": "x", "size_bits": 64, "reg": "rdi"}],
                "output": {"kind": "register", "target": "rax"}
            }
        }),
    );
    assert_eq!(e_llvm_smt.code, ErrorCode::BadInput);
    assert!(e_llvm_smt.message.contains("Formal SMT equivalence is not supported for raw LLVM IR"));

    // Epistemic verification tier separation
    let c_finite = classify_verification_conclusion(VerificationInput {
        proof_mode: ProofMode::FiniteVectors,
        candidate_kind: RecoveredCandidateKind::Ast,
        finite_all_passed: true,
        finite_total: 25,
        smt_proved: false,
        side_effects_proved: false,
        observed_memory_writes: false,
        domain_total: true,
    });
    assert_eq!(c_finite.assurance_level, "dynamic_call_observation");
    assert!(!c_finite.smt_formal_proved);
    assert!(!c_finite.universal_equivalence_claimed);

    let c_smt_full = classify_verification_conclusion(VerificationInput {
        proof_mode: ProofMode::SmtFormal,
        candidate_kind: RecoveredCandidateKind::Smt2,
        finite_all_passed: true,
        finite_total: 25,
        smt_proved: true,
        side_effects_proved: true,
        observed_memory_writes: true,
        domain_total: true,
    });
    assert_eq!(c_smt_full.assurance_level, "algorithm_recovery");
    assert!(c_smt_full.smt_formal_proved);
    assert_eq!(c_smt_full.formal_proof_scope.as_deref(), Some("full_algorithm"));
    assert!(!c_smt_full.universal_equivalence_claimed);

    let c_smt_ret = classify_verification_conclusion(VerificationInput {
        proof_mode: ProofMode::SmtFormal,
        candidate_kind: RecoveredCandidateKind::Smt2,
        finite_all_passed: true,
        finite_total: 25,
        smt_proved: true,
        side_effects_proved: false,
        observed_memory_writes: true,
        domain_total: true,
    });
    assert_eq!(c_smt_ret.assurance_level, "dynamic_call_observation");
    assert_eq!(c_smt_ret.formal_proof_scope.as_deref(), Some("return_only"));

    let c_llvm = classify_verification_conclusion(VerificationInput {
        proof_mode: ProofMode::Both,
        candidate_kind: RecoveredCandidateKind::LlvmIr,
        finite_all_passed: true,
        finite_total: 10,
        smt_proved: false,
        side_effects_proved: false,
        observed_memory_writes: false,
        domain_total: true,
    });
    assert_eq!(c_llvm.assurance_level, "dynamic_call_observation");
    assert_eq!(c_llvm.proof_label, "dual_machine_code_finite_vectors_only");
    assert!(!c_llvm.smt_formal_proved);
}

// ---------------------------------------------------------------------------
// 7. deobfuscate / elf_lief_inspect / so_dump_repair / capability_capa_inspect
// ---------------------------------------------------------------------------

#[test]
fn deobfuscate_elf_sofixer_and_capa_enforce_boundaries_and_missing_dependency_status() {
    let tmp = tempfile::tempdir().unwrap();
    let sample = tmp.path().join("sample.so");
    std::fs::write(&sample, b"\x7fELF\x02\x01\x01\x00").unwrap();
    let eng = deep_engine(tmp.path());

    // deobfuscate: status lists all 5 backends
    let d_st = call_ok(&eng, "deobfuscate_run", json!({"action": "status"}));
    assert_eq!(d_st["backends"].as_array().unwrap().len(), 5);

    // msynth rejects non-{8,16,32,64} bit_width
    let e_bw = call_err(&eng, "deobfuscate_run", json!({"action": "analyze", "backend": "msynth", "expression": "x ^ y", "bit_width": 24}));
    assert_eq!(e_bw.code, ErrorCode::BadInput);

    // d810-ng rejects missing `function`
    let e_d810 = call_err(&eng, "deobfuscate_run", json!({"action": "analyze", "backend": "d810-ng", "path": sample.display().to_string()}));
    assert_eq!(e_d810.code, ErrorCode::BadInput);

    // In-place overwrite (`path == out`) rejected
    let e_inplace = call_err(
        &eng,
        "deobfuscate_run",
        json!({"action": "analyze", "backend": "simplify", "path": sample.display().to_string(), "out": sample.display().to_string()}),
    );
    assert_eq!(e_inplace.code, ErrorCode::BadInput);
    assert!(e_inplace.message.contains("In-place overwrite is forbidden"));

    // BlackDex requires explicit device
    let e_bd = call_err(&eng, "deobfuscate_run", json!({"action": "analyze", "backend": "blackdex", "package_name": "com.example.app"}));
    assert_eq!(e_bd.code, ErrorCode::BadInput);

    // so_dump_repair: rejects missing base_address, rejects aliasing output_path == dump_path
    let dump_file = tmp.path().join("mem.dump");
    std::fs::write(&dump_file, b"\x7fELF").unwrap();
    let e_no_base = call_err(&eng, "so_dump_repair", json!({"action": "repair", "dump_path": dump_file.display().to_string()}));
    assert_eq!(e_no_base.code, ErrorCode::BadInput);

    let e_alias = call_err(
        &eng,
        "so_dump_repair",
        json!({
            "action": "repair",
            "original_sample_path": sample.display().to_string(),
            "dump_path": dump_file.display().to_string(),
            "output_path": dump_file.display().to_string(),
            "base_address": "0x70000000"
        }),
    );
    assert_eq!(e_alias.code, ErrorCode::BadInput);

    let e_so_miss = call_err(
        &eng,
        "so_dump_repair",
        json!({
            "action": "repair",
            "original_sample_path": sample.display().to_string(),
            "dump_path": dump_file.display().to_string(),
            "output_path": tmp.path().join("repaired.so").display().to_string(),
            "base_address": "0x70000000"
        }),
    );
    assert_eq!(e_so_miss.code, ErrorCode::EngineMissing);
    assert_eq!(e_so_miss.details.as_ref().unwrap()["dependency"], "sofixer");

    // elf_lief_inspect: status & query parameter checks
    let elf_st = call_ok(&eng, "elf_lief_inspect", json!({"action": "status"}));
    assert_eq!(elf_st["action"], "status");
    let e_elf_no_path = call_err(&eng, "elf_lief_inspect", json!({"action": "query"}));
    assert_eq!(e_elf_no_path.code, ErrorCode::BadInput);

    // capability_capa_inspect: status marks static_candidate, detect reports structured missing dependency
    let capa_st = call_ok(&eng, "capability_capa_inspect", json!({"action": "status"}));
    assert_eq!(capa_st["evidence_role"], "static_candidate");
    assert_eq!(capa_st["is_execution_proof"], false);

    let e_capa_miss = call_err(&eng, "capability_capa_inspect", json!({"action": "detect", "sample_path": sample.display().to_string()}));
    assert_eq!(e_capa_miss.code, ErrorCode::EngineMissing);
    assert_eq!(e_capa_miss.details.as_ref().unwrap()["evidence_role"], "static_candidate");
}
