//! Frida Android JNI / native function observation tools and Ghidra/project JNI enrichment:
//! - `frida_jni_register`: `libart.so` + `JNIEnv` index 215 `RegisterNatives` hook; strictly
//!   `confirmed` ONLY when `retval == 0` (non-zero is `rejected`); owned-handle cleanup only.
//! - `frida_native_functions`: bounded `args_decode`, `max_buffer_bytes`, `max_events`, owned-handle cleanup.
//! - `frida_jni_trace`: MIT `jnitrace-engine` v1.1.1 bounded JNI API tracing with self-cleanup.
//! - `jni_enrich`: dry-run preview (default `dry_run: true`) -> verified apply to project/Ghidra
//!   preserving provenance (`static_export` / `dynamic_register_natives`), SHA-256 verification,
//!   ELF executable segment bounds, and canonical JNI C prototypes.

use crate::runtime_sessions::{DynamicEventInput, DynamicEventKind, DynamicEventSource, RuntimeSessionRegistry};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::frida::{
    Attach, Frida, JniRegisterOptions, JniTraceOptions, NativeFunctionsOptions, Selector, build_jni_register_script, build_jni_trace_script,
    build_native_functions_script, classify_register_natives_confirmation, parse_frida_trace_events,
};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Subject, ToolError, sha256_hex};
use craft_anything_formats::elf;
use craft_anything_platform::fs::write_atomic;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn d_true() -> bool {
    true
}

fn d_duration_ms() -> u64 {
    5000
}

pub fn specs() -> Vec<ToolSpec> {
    let frida_effects = Effects::EXECUTES_FOREIGN_CODE.union(Effects::MUTATES_DEVICE).union(Effects::LAUNCHES_PROCESS).union(Effects::MUTATES_SESSION);

    vec![
        ToolSpec {
            id: "frida_jni_register",
            title: "Trace Android JNI RegisterNatives via Frida",
            summary: "Attach or preview the `jni_register` Frida template targeting `libart.so` and `JNIEnv` vtable index 215. Strictly marks registrations as `confirmed` ONLY when `retval == 0` (non-zero is `rejected`), cleans up only its own hook listeners (never calls global `Interceptor.detachAll`), and records parsed events into `RuntimeSessionRegistry` when `runtime_session_id` is supplied.",
            beginner: "Observe dynamic JNI RegisterNatives bindings on an Android app.",
            toolset: Toolset::Frida,
            effects: frida_effects,
            requires: Requires::Nothing,
            input_schema: schema_of::<FridaJniRegisterParams>,
            run: frida_jni_register,
        },
        ToolSpec {
            id: "frida_native_functions",
            title: "Trace native functions with bounded decoding via Frida",
            summary: "Attach or preview the bounded `native_functions` Frida template with explicit `symbols`/`offsets`, `args_decode`, clamped `max_buffer_bytes` (16..=4096) and `max_events` (1..=1000). Cleans up only its own hook listeners (never global `Interceptor.detachAll`).",
            beginner: "Trace native library function arguments and return values with safe buffer limits.",
            toolset: Toolset::Frida,
            effects: frida_effects,
            requires: Requires::Nothing,
            input_schema: schema_of::<FridaNativeFunctionsParams>,
            run: frida_native_functions,
        },
        ToolSpec {
            id: "frida_jni_trace",
            title: "Trace JNI APIs via embedded MIT jnitrace-engine",
            summary: "Attach or preview bounded JNI API tracing powered by the embedded MIT `jnitrace-engine` v1.1.1 bundle. Requires explicit `module`/`libraries`, validates requested `jni_apis` against NDK metadata, bounds `max_events`/`max_buffer_bytes`, and automatically detaches on limit or timeout.",
            beginner: "Trace JNI API calls made by a specific native Android library safely.",
            toolset: Toolset::Frida,
            effects: frida_effects,
            requires: Requires::Nothing,
            input_schema: schema_of::<FridaJniTraceParams>,
            run: frida_jni_trace,
        },
        ToolSpec {
            id: "jni_enrich",
            title: "Preview and apply verified JNI bindings to project / Ghidra",
            summary: "Dry-run preview (`dry_run: true` default) and verified commit of JNI native bindings into project annotations / Ghidra metadata. Verifies target `.so` SHA-256 and ELF executable segment bounds, generates canonical JNI C prototypes, strictly accepts only `static_export` or `confirmed` (`retval == 0`) dynamic registrations, and preserves full source provenance.",
            beginner: "Preview or apply verified JNI method names and prototypes to a native library project.",
            toolset: Toolset::Android,
            effects: Effects::MUTATES_TARGET.union(Effects::MUTATES_SESSION).union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<JniEnrichParams>,
            run: jni_enrich,
        },
    ]
}

// ---------------------------------------------------------------------------
// Shared Frida Live Execution Helper
// ---------------------------------------------------------------------------

struct FridaTemplateRun<'a> {
    tool_id: &'static str,
    script: &'a str,
    device_id: Option<&'a str>,
    pid: Option<u32>,
    program: Option<&'a str>,
    duration_ms: u64,
    runtime_session_id: Option<&'a str>,
}

struct FridaTemplateOutcome {
    messages: Vec<String>,
    events: Vec<Value>,
    exit_code: Option<i32>,
}

fn execute_frida_template(ctx: &mut Ctx<'_>, run_req: FridaTemplateRun<'_>) -> Result<FridaTemplateOutcome, ToolError> {
    let tool_id = run_req.tool_id;
    let script = run_req.script;
    let device = run_req.device_id.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        ToolError::invalid(format!("{tool_id} live execution requires an explicit `device_id` (pass `dry_run: true` for offline script preview)"))
    })?;
    let attach = if let Some(pid_val) = run_req.pid {
        if pid_val == 0 {
            return Err(ToolError::invalid("pid must be > 0"));
        }
        Attach::Pid(pid_val)
    } else if let Some(prog) = run_req.program.map(str::trim).filter(|s| !s.is_empty()) {
        Attach::Spawn { program: PathBuf::from(prog), argv: Vec::new() }
    } else {
        return Err(ToolError::invalid(format!("{tool_id} live execution requires `pid` or `program`")));
    };

    let store_dir = ctx.session.settings.engine_store_dir();
    let Some(frida_bin) = craft_anything_engines::locate("frida", &ctx.session.settings.engines.tools, &store_dir) else {
        return Err(ToolError::new(ErrorCode::EngineMissing, "Frida CLI (`frida`) is not installed.")
            .with_remediation("Install Frida via `setup_install_plan` or configure its path in Settings -> Engines."));
    };

    let dur = Duration::from_millis(run_req.duration_ms.clamp(200, 60_000));
    let frida = Frida::new(&frida_bin).timeout(dur);
    let selector = Selector { device_id: Some(device.to_string()), remote: None };
    let tmp_script = std::env::temp_dir().join(format!("craft-{tool_id}-{}-{}.js", std::process::id(), &sha256_hex(script.as_bytes())[..8]));
    write_atomic(&tmp_script, script.as_bytes())?;
    let run = frida.run_script(&selector, &attach, &tmp_script);
    let _ = std::fs::remove_file(&tmp_script);
    let run = run?;
    let messages: Vec<String> = run.stdout_text().lines().map(str::to_string).collect();
    let events = parse_frida_trace_events(&messages);

    if let Some(sid) = run_req.runtime_session_id
        && !events.is_empty()
    {
        let dyn_events: Vec<DynamicEventInput> = events
            .iter()
            .map(|ev| DynamicEventInput {
                source: DynamicEventSource::Frida,
                kind: DynamicEventKind::Trace,
                channel: Some(tool_id.to_string()),
                target: ev.get("class").or_else(|| ev.get("target")).and_then(Value::as_str).map(str::to_string),
                payload: Some(ev.clone()),
                raw: None,
                metadata: None,
            })
            .collect();
        let _ = RuntimeSessionRegistry::push_events(ctx.session, sid, dyn_events, None);
    }

    Ok(FridaTemplateOutcome { messages, events, exit_code: run.code })
}

// ---------------------------------------------------------------------------
// 1. frida_jni_register
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaJniRegisterParams {
    /// Preview mode (`dry_run: true` generates and returns the bounded script without requiring a live device).
    #[serde(default)]
    pub dry_run: bool,
    /// Explicit Frida device serial (required when `dry_run: false`).
    #[serde(default)]
    pub device_id: Option<String>,
    /// Target PID (when attaching).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Target package/program (when spawning).
    #[serde(default)]
    pub program: Option<String>,
    /// Optional explicit module name containing RegisterNatives.
    #[serde(default)]
    pub module: Option<String>,
    /// Optional explicit symbol name override.
    #[serde(default)]
    pub symbol: Option<String>,
    /// Bounded max RegisterNatives events (1..=1000, default 100).
    #[serde(default)]
    pub max_events: Option<u32>,
    /// Bounded max methods read per RegisterNatives call (1..=500, default 500).
    #[serde(default)]
    pub max_methods: Option<u32>,
    /// Capture duration in ms (default 5000, max 60000).
    #[serde(default = "d_duration_ms")]
    pub duration_ms: u64,
    /// Optional `RuntimeSessionRegistry` ID to append parsed events.
    #[serde(default)]
    pub runtime_session_id: Option<String>,
}

fn frida_jni_register(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FridaJniRegisterParams = parse_params(params)?;
    let script = build_jni_register_script(&JniRegisterOptions {
        module: p.module.clone(),
        symbol: p.symbol.clone(),
        max_events: p.max_events,
        max_methods: p.max_methods,
    });
    let script_sha = sha256_hex(script.as_bytes());

    if p.dry_run {
        return Ok(ToolOutput::Value(json!({
            "template": "jni_register",
            "dry_run": true,
            "script_sha256": script_sha,
            "script": script,
            "contracts": {
                "jni_env_index": 215,
                "confirmed_only_when_retval_zero": true,
                "owned_listener_cleanup_only": true,
            }
        })));
    }

    let FridaTemplateOutcome { messages, events, exit_code } = execute_frida_template(
        ctx,
        FridaTemplateRun {
            tool_id: "frida_jni_register",
            script: &script,
            device_id: p.device_id.as_deref(),
            pid: p.pid,
            program: p.program.as_deref(),
            duration_ms: p.duration_ms,
            runtime_session_id: p.runtime_session_id.as_deref(),
        },
    )?;

    let mut confirmed = Vec::new();
    let mut rejected = Vec::new();
    for ev in &events {
        if let Ok(is_confirmed) = classify_register_natives_confirmation(ev) {
            if is_confirmed {
                confirmed.push(ev.clone());
            } else {
                rejected.push(ev.clone());
            }
        }
    }

    let result = json!({
        "template": "jni_register",
        "dry_run": false,
        "script_sha256": script_sha,
        "exit_code": exit_code,
        "confirmed_count": confirmed.len(),
        "rejected_count": rejected.len(),
        "confirmed": confirmed,
        "rejected": rejected,
        "raw_messages_count": messages.len(),
    });
    let subject = Subject { kind: "device".into(), sha256: Some(script_sha), name: Some("frida:jni_register".into()) };
    let ev = EvidenceBuilder::new("frida_jni_register", subject, Environment::builtin(ctx.session.clean_room()))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(format!("Captured {} confirmed and {} rejected RegisterNatives events.", confirmed.len(), rejected.len()))
        .coverage(Coverage::complete(events.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------
// 2. frida_native_functions
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaNativeFunctionsParams {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub offsets: Vec<String>,
    #[serde(default)]
    pub args_count: Option<u32>,
    /// Argument index (as string `"0"`, `"1"`, …) -> decoder (`pointer`, `int`, `uint`, `int64`, `uint64`, `string`, `utf8`, `utf16`, `buffer`, `hexdump`).
    #[serde(default)]
    pub args_decode: BTreeMap<String, String>,
    #[serde(default = "d_true")]
    pub retval: bool,
    #[serde(default)]
    pub backtrace: Option<String>,
    #[serde(default)]
    pub max_events: Option<u32>,
    #[serde(default)]
    pub max_buffer_bytes: Option<u32>,
    #[serde(default = "d_duration_ms")]
    pub duration_ms: u64,
    #[serde(default)]
    pub runtime_session_id: Option<String>,
}

fn frida_native_functions(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FridaNativeFunctionsParams = parse_params(params)?;
    let script = build_native_functions_script(&NativeFunctionsOptions {
        module: p.module.clone(),
        symbols: p.symbols.clone(),
        offsets: p.offsets.clone(),
        args_count: p.args_count,
        args_decode: p.args_decode.clone(),
        retval: p.retval,
        backtrace: p.backtrace.clone(),
        max_events: p.max_events,
        max_buffer_bytes: p.max_buffer_bytes,
    })?;
    let script_sha = sha256_hex(script.as_bytes());

    if p.dry_run {
        return Ok(ToolOutput::Value(json!({
            "template": "native_functions",
            "dry_run": true,
            "script_sha256": script_sha,
            "script": script,
            "contracts": {
                "owned_listener_cleanup_only": true,
                "max_buffer_bytes_clamped": craft_anything_engines::frida::clamp_max_buffer_bytes(p.max_buffer_bytes),
                "max_events_clamped": craft_anything_engines::frida::clamp_max_events(p.max_events),
            }
        })));
    }

    let FridaTemplateOutcome { messages, events, exit_code } = execute_frida_template(
        ctx,
        FridaTemplateRun {
            tool_id: "frida_native_functions",
            script: &script,
            device_id: p.device_id.as_deref(),
            pid: p.pid,
            program: p.program.as_deref(),
            duration_ms: p.duration_ms,
            runtime_session_id: p.runtime_session_id.as_deref(),
        },
    )?;

    let result = json!({
        "template": "native_functions",
        "dry_run": false,
        "script_sha256": script_sha,
        "exit_code": exit_code,
        "event_count": events.len(),
        "events": events,
        "raw_messages_count": messages.len(),
    });
    let subject = Subject { kind: "device".into(), sha256: Some(script_sha), name: Some("frida:native_functions".into()) };
    let ev = EvidenceBuilder::new("frida_native_functions", subject, Environment::builtin(ctx.session.clean_room()))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(format!("Captured {} bounded native function trace event(s).", events.len()))
        .coverage(Coverage::complete(events.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------
// 3. frida_jni_trace
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FridaJniTraceParams {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub libraries: Vec<String>,
    #[serde(default)]
    pub jni_apis: Vec<String>,
    #[serde(default)]
    pub include_exports: Vec<String>,
    #[serde(default)]
    pub exclude_exports: Vec<String>,
    #[serde(default)]
    pub max_events: Option<u32>,
    #[serde(default)]
    pub max_buffer_bytes: Option<u32>,
    #[serde(default)]
    pub backtrace: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
    #[serde(default = "d_duration_ms")]
    pub duration_ms: u64,
    #[serde(default)]
    pub runtime_session_id: Option<String>,
}

fn frida_jni_trace(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FridaJniTraceParams = parse_params(params)?;
    let script = build_jni_trace_script(&JniTraceOptions {
        module: p.module.clone(),
        libraries: p.libraries.clone(),
        jni_apis: p.jni_apis.clone(),
        include_exports: p.include_exports.clone(),
        exclude_exports: p.exclude_exports.clone(),
        max_events: p.max_events,
        max_buffer_bytes: p.max_buffer_bytes,
        backtrace: p.backtrace.clone(),
        timeout_secs: p.timeout_secs,
    })?;
    let script_sha = sha256_hex(script.as_bytes());

    if p.dry_run {
        return Ok(ToolOutput::Value(json!({
            "template": "jni_trace",
            "engine": "jnitrace-engine@1.1.1 (MIT)",
            "dry_run": true,
            "script_sha256": script_sha,
            "script_bytes": script.len(),
            "script": script,
            "contracts": {
                "owned_listener_cleanup_only": true,
                "max_buffer_bytes_clamped": craft_anything_engines::frida::clamp_max_buffer_bytes(p.max_buffer_bytes),
                "max_events_clamped": craft_anything_engines::frida::clamp_max_events(p.max_events),
            }
        })));
    }

    let FridaTemplateOutcome { messages, events, exit_code } = execute_frida_template(
        ctx,
        FridaTemplateRun {
            tool_id: "frida_jni_trace",
            script: &script,
            device_id: p.device_id.as_deref(),
            pid: p.pid,
            program: p.program.as_deref(),
            duration_ms: p.duration_ms,
            runtime_session_id: p.runtime_session_id.as_deref(),
        },
    )?;

    let result = json!({
        "template": "jni_trace",
        "engine": "jnitrace-engine@1.1.1 (MIT)",
        "dry_run": false,
        "script_sha256": script_sha,
        "exit_code": exit_code,
        "event_count": events.len(),
        "events": events,
        "raw_messages_count": messages.len(),
    });
    let subject = Subject { kind: "device".into(), sha256: Some(script_sha), name: Some("frida:jni_trace".into()) };
    let ev = EvidenceBuilder::new("frida_jni_trace", subject, Environment::builtin(ctx.session.clean_room()))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(format!("Captured {} bounded jnitrace-engine event(s).", events.len()))
        .coverage(Coverage::complete(events.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------
// 4. jni_enrich (Preview -> Verified Commit with Provenance)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JniBindingInput {
    pub class_name: String,
    pub method_name: String,
    pub descriptor: String,
    /// Binding provenance: `static_export` or `dynamic_register_natives`.
    pub source: String,
    /// Registration status (`confirmed` or `static_export`; `rejected` and `unresolved` are strictly refused).
    pub status: String,
    /// For dynamic `RegisterNatives`, integer return value (MUST be `0` to be eligible).
    #[serde(default)]
    pub retval: Option<i32>,
    /// Static virtual address or module-relative offset (`"0x1234"`).
    pub address: String,
    /// Whether the Java method is `static` (selects `jclass clazz` vs `jobject thiz`).
    #[serde(default)]
    pub is_static: bool,
    /// Optional supporting evidence ID for provenance traceability.
    #[serde(default)]
    pub evidence_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JniEnrichParams {
    /// Path to the target native `.so` ELF binary.
    pub so_path: String,
    /// Optional expected SHA-256 of the target `.so` (mismatches abort enrichment immediately).
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// Candidate JNI bindings to preview or commit.
    pub bindings: Vec<JniBindingInput>,
    /// Default `true`: previews eligible/skipped/rejected bindings & JNI prototypes without writing.
    #[serde(default = "d_true")]
    pub dry_run: bool,
    /// Optional output manifest path when `dry_run: false` (defaults to `.cany/artifacts/jni-enrichment-<sha8>.json`).
    #[serde(default)]
    pub output_manifest_path: Option<String>,
}

/// Convert a JVM descriptor `(params)ret` into a canonical JNI C function prototype.
pub fn jni_descriptor_to_c_prototype(symbol_name: &str, descriptor: &str, is_static: bool) -> String {
    let (params_raw, ret_raw) = descriptor.strip_prefix('(').and_then(|s| s.split_once(')')).unwrap_or(("", "V"));
    let ret_ty = jvm_type_to_jni_c(ret_raw);
    let mut args = vec!["JNIEnv *env".to_string(), if is_static { "jclass clazz" } else { "jobject thiz" }.to_string()];

    let bytes = params_raw.as_bytes();
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'L' {
            if let Some(semi) = params_raw[i..].find(';') {
                i = i + semi + 1;
            } else {
                break;
            }
        } else {
            i += 1;
        }
        let token = &params_raw[start..i];
        args.push(format!("{} arg{arg_idx}", jvm_type_to_jni_c(token)));
        arg_idx += 1;
    }

    format!("{ret_ty} {symbol_name}({})", args.join(", "))
}

fn jvm_type_to_jni_c(desc: &str) -> &'static str {
    match desc {
        "V" => "void",
        "Z" => "jboolean",
        "B" => "jbyte",
        "C" => "jchar",
        "S" => "jshort",
        "I" => "jint",
        "J" => "jlong",
        "F" => "jfloat",
        "D" => "jdouble",
        "Ljava/lang/String;" => "jstring",
        "Ljava/lang/Class;" => "jclass",
        "Ljava/lang/Throwable;" => "jthrowable",
        "[Z" => "jbooleanArray",
        "[B" => "jbyteArray",
        "[C" => "jcharArray",
        "[S" => "jshortArray",
        "[I" => "jintArray",
        "[J" => "jlongArray",
        "[F" => "jfloatArray",
        "[D" => "jdoubleArray",
        s if s.starts_with('[') => "jobjectArray",
        _ => "jobject",
    }
}

fn parse_hex_or_dec_u64(raw: &str) -> Result<u64, ToolError> {
    let t = raw.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).map_err(|e| ToolError::invalid(format!("Invalid hex address '{t}': {e}")))
    } else {
        t.parse::<u64>().map_err(|e| ToolError::invalid(format!("Invalid address '{t}': {e}")))
    }
}

fn jni_enrich(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: JniEnrichParams = parse_params(params)?;
    let so_path = Path::new(&p.so_path);
    if !so_path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Target .so binary not found: {}", so_path.display())));
    }
    let bytes = std::fs::read(so_path).map_err(|e| ToolError::io(so_path.display(), e))?;
    let actual_sha = sha256_hex(&bytes);
    if let Some(expected) = p.expected_sha256.as_deref()
        && !expected.eq_ignore_ascii_case(&actual_sha)
    {
        return Err(ToolError::invalid(format!("Target .so SHA-256 mismatch: expected {expected}, actual {actual_sha}; refusing to enrich mismatched binary")));
    }

    // Parse ELF program headers for load bias & executable PT_LOAD bounds.
    let phdrs = elf::program_headers(&bytes).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("Target .so is not a valid ELF: {e}")))?;
    let is_arm32 = bytes.get(4) == Some(&1) && bytes.get(18).zip(bytes.get(19)).is_some_and(|(&lo, &hi)| u16::from_le_bytes([lo, hi]) == 40);
    let min_load_vaddr = phdrs.iter().filter(|ph| ph.p_type == 1).map(|ph| ph.vaddr).min().unwrap_or(0);
    let exec_ranges: Vec<(u64, u64)> =
        phdrs.iter().filter(|ph| ph.p_type == 1 && (ph.p_flags & 1) != 0).map(|ph| (ph.vaddr, ph.vaddr.saturating_add(ph.mem_size))).collect();

    let mut eligible = Vec::new();
    let mut rejected = Vec::new();

    for b in &p.bindings {
        let is_dynamic = b.source.eq_ignore_ascii_case("dynamic_register_natives");
        let is_static = b.source.eq_ignore_ascii_case("static_export");
        if !is_dynamic && !is_static {
            rejected.push(json!({"binding": b, "reason": format!("unsupported_source:{}", b.source)}));
            continue;
        }
        if is_dynamic {
            if !b.status.eq_ignore_ascii_case("confirmed") || b.retval != Some(0) {
                rejected.push(json!({
                    "binding": b,
                    "reason": "dynamic_registration_requires_status_confirmed_and_retval_zero",
                }));
                continue;
            }
        } else if !b.status.eq_ignore_ascii_case("static_export") && !b.status.eq_ignore_ascii_case("confirmed") {
            rejected.push(json!({"binding": b, "reason": format!("ineligible_status:{}", b.status)}));
            continue;
        }

        let raw_addr = match parse_hex_or_dec_u64(&b.address) {
            Ok(a) => a,
            Err(e) => {
                rejected.push(json!({"binding": b, "reason": e.message}));
                continue;
            }
        };
        let normalized_addr = if is_arm32 { raw_addr & !1u64 } else { raw_addr };
        // Support either static vaddr or runtime-base-relative offset (if normalized_addr < min_load_vaddr, add min_load_vaddr).
        let candidate_vaddr = if normalized_addr < min_load_vaddr { normalized_addr.saturating_add(min_load_vaddr) } else { normalized_addr };
        if !exec_ranges.is_empty() && !exec_ranges.iter().any(|&(lo, hi)| candidate_vaddr >= lo && candidate_vaddr < hi) {
            rejected.push(json!({
                "binding": b,
                "reason": format!("address_outside_executable_pt_load:0x{candidate_vaddr:x}"),
            }));
            continue;
        }

        let safe_cls = b.class_name.replace(['.', '/', '$'], "_");
        let safe_method = b.method_name.replace(['<', '>', '$'], "_");
        let jni_symbol = format!("JNI_{safe_cls}_{safe_method}");
        let prototype = jni_descriptor_to_c_prototype(&jni_symbol, &b.descriptor, b.is_static);
        let comment = format!(
            "[craft:jni_enrich] source={} status={} class={} method={} desc={} so_sha256={} evidence_id={}",
            b.source,
            b.status,
            b.class_name,
            b.method_name,
            b.descriptor,
            &actual_sha[..12],
            b.evidence_id.as_deref().unwrap_or("none"),
        );

        eligible.push(json!({
            "class_name": b.class_name,
            "method_name": b.method_name,
            "descriptor": b.descriptor,
            "source": b.source,
            "status": b.status,
            "retval": b.retval,
            "evidence_id": b.evidence_id,
            "target_vaddr": format!("0x{candidate_vaddr:x}"),
            "target_vaddr_u64": candidate_vaddr,
            "symbol_name": jni_symbol,
            "prototype": prototype,
            "provenance_comment": comment,
        }));
    }

    let mut applied_annotations = 0usize;
    let mut manifest_written_path: Option<String> = None;

    if !p.dry_run && !eligible.is_empty() {
        // Apply to active session target annotations if the open target matches this `.so`.
        if let Ok(open) = ctx.session.active_mut() {
            let open_matches = std::fs::canonicalize(&open.target.path).ok().zip(std::fs::canonicalize(so_path).ok()).is_some_and(|(a, b)| a == b);
            if open_matches {
                for item in &eligible {
                    if let (Some(addr), Some(sym), Some(comment)) = (
                        item.get("target_vaddr_u64").and_then(Value::as_u64),
                        item.get("symbol_name").and_then(Value::as_str),
                        item.get("provenance_comment").and_then(Value::as_str),
                    ) {
                        open.annotations.names.insert(addr, sym.to_string());
                        open.annotations.comments.insert(addr, comment.to_string());
                        applied_annotations += 1;
                    }
                }
            }
        }

        // Persist provenance-annotated JNI enrichment manifest for Ghidra/project replay.
        let dest = match p.output_manifest_path.as_deref() {
            Some(explicit) if !explicit.trim().is_empty() => PathBuf::from(explicit.trim()),
            _ => ctx
                .session
                .project
                .as_ref()
                .map(|pr| pr.root.join("artifacts").join(format!("jni-enrichment-{}.json", &actual_sha[..8])))
                .unwrap_or_else(|| so_path.with_extension("jni-enrichment.json")),
        };
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
        }
        let manifest_doc = json!({
            "schema": "craft.jni_enrichment.v1",
            "so_path": p.so_path,
            "so_sha256": actual_sha,
            "min_load_vaddr": format!("0x{min_load_vaddr:x}"),
            "entries": eligible,
        });
        let manifest_bytes = serde_json::to_vec_pretty(&manifest_doc).map_err(|e| ToolError::internal(e.to_string()))?;
        write_atomic(&dest, &manifest_bytes)?;
        manifest_written_path = Some(dest.display().to_string());
    }

    let result = json!({
        "dry_run": p.dry_run,
        "so_path": p.so_path,
        "so_sha256": actual_sha,
        "eligible_count": eligible.len(),
        "rejected_count": rejected.len(),
        "applied_session_annotations": applied_annotations,
        "manifest_path": manifest_written_path,
        "eligible": eligible,
        "rejected": rejected,
    });
    let summary = if p.dry_run {
        format!("Dry-run JNI enrichment preview for {}: {} eligible, {} rejected.", p.so_path, eligible.len(), rejected.len())
    } else {
        format!(
            "Committed {} JNI enrichment binding(s) for {} ({} rejected, {} active annotations).",
            eligible.len(),
            p.so_path,
            rejected.len(),
            applied_annotations
        )
    };
    let subject = Subject { kind: "native".into(), sha256: Some(actual_sha), name: Some(p.so_path.clone()) };
    let ev = EvidenceBuilder::new("jni_enrich", subject, Environment::builtin(ctx.session.clean_room()))
        .authority(Authority::OurRun)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(summary)
        .coverage(Coverage::complete((eligible.len() + rejected.len()) as u64))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}
