//! Unidbg native emulation tool (`unidbg_emulate`):
//! `status` / `scaffold` / `launch` / `call` / `stop`, strictly enforcing:
//! - Isolated JDK 8 via `craft_anything_platform::runtime_env::resolve_unidbg_jdk8` (never mutates global Java)
//! - Loopback-only (`127.0.0.1` / `::1` / `localhost`) binding & connection + JVM SecurityManager guard
//! - Typed parameter encoding (`bytes`: UTF-8 / `0x` hex / `b64:`, `int`/`long`: dec/`0x`, `string`: `b64:`)
//! - `RuntimeSessionRegistry` lifecycle & event logging (`RuntimeSessionKind::Unidbg`).

use crate::runtime_sessions::{
    DynamicEventInput, DynamicEventKind, DynamicEventSource, RegisterRuntimeSessionInput, RuntimeSessionKind, RuntimeSessionRecoveryHint,
    RuntimeSessionRegistry, RuntimeSessionStatus,
};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::unidbg::{
    DEFAULT_UNIDBG_HOST, DEFAULT_UNIDBG_PORT, UnidbgArch, UnidbgBackend, UnidbgEnvProfile, UnidbgHarnessOptions, UnidbgHarnessParam, UnidbgParamType,
    UnidbgTargetKind, assemble_unidbg_classpath, build_isolated_jdk8_env, call_loopback_mcp_tool, check_unidbg_launch_prerequisites, encode_typed_arg,
    generate_unidbg_harness, inspect_unidbg_environment, locate_unidbg_dir, sse_endpoint_url, validate_loopback_host, validate_port,
};
use craft_anything_evidence::{Authority, Confidence, Coverage, Environment, ErrorCode, EvidenceBuilder, Subject, ToolError, sha256_hex};
use craft_anything_platform::fs::write_atomic;
use craft_anything_platform::process::{Process, RunningProcess};
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env, resolve_unidbg_jdk8};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

fn d_true() -> bool {
    true
}

fn d_port() -> u16 {
    DEFAULT_UNIDBG_PORT
}

fn d_host() -> String {
    DEFAULT_UNIDBG_HOST.into()
}

fn d_api_level() -> u32 {
    23
}

fn d_timeout_secs() -> u64 {
    60
}

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "unidbg_emulate",
        title: "Unidbg native emulation (status / scaffold / launch / call / stop)",
        summary: "Manage isolated JDK 8 Unidbg emulation harnesses for Android `.so` / JNI (and iOS `.ipa`) targets. Enforces loopback-only (`127.0.0.1` / `::1`) binding with JVM SecurityManager guard, typed parameter encoding (`0x` hex / `b64:` / UTF-8), SSE MCP dispatch, and `RuntimeSessionRegistry` lifecycle tracking.",
        beginner: "Scaffold, launch, call, or stop a local Unidbg native emulation harness.",
        toolset: Toolset::Android,
        effects: Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS).union(Effects::EXECUTES_FOREIGN_CODE).union(Effects::MUTATES_SESSION),
        requires: Requires::Nothing,
        input_schema: schema_of::<UnidbgEmulateParams>,
        run: unidbg_emulate,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnidbgAction {
    Status,
    Scaffold,
    Launch,
    Call,
    Stop,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnidbgParamSchema {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: String,
    #[serde(default)]
    pub class_name: Option<String>,
    #[serde(default)]
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnidbgEnvProfileParam {
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub files_dir: Option<String>,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub api_level: Option<u32>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnidbgEmulateParams {
    pub action: UnidbgAction,
    /// Target kind (`jni` or `ipa`, default `jni`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Target `.so` or `.ipa` path (for `scaffold` / `launch`).
    #[serde(default)]
    pub target_path: Option<String>,
    /// Optional APK path to pass to `createDalvikVM(new File(...))`.
    #[serde(default)]
    pub apk_path: Option<String>,
    /// JNI method name or exported symbol name.
    #[serde(default)]
    pub entry: Option<String>,
    /// JNI class internal name (e.g. `com/example/Sign`).
    #[serde(default)]
    pub class_name: Option<String>,
    /// JNI method signature (e.g. `([BI)Ljava/lang/String;`).
    #[serde(default)]
    pub method_signature: Option<String>,
    #[serde(default = "d_true")]
    pub is_static: bool,
    #[serde(default = "d_true")]
    pub call_on_load: bool,
    /// Architecture (`arm64` or `arm32`, default `arm64`).
    #[serde(default)]
    pub arch: Option<String>,
    /// Emulation backend (`unicorn2` or `dynarmic`, default `unicorn2`).
    #[serde(default)]
    pub backend: Option<String>,
    /// Loopback bind/connect host (MUST be `127.0.0.1`, `::1`, or `localhost`).
    #[serde(default = "d_host")]
    pub host: String,
    /// Loopback MCP port (default `9239`).
    #[serde(default = "d_port")]
    pub port: u16,
    /// Android API level for `AndroidResolver` (default `23`).
    #[serde(default = "d_api_level")]
    pub api_level: u32,
    /// Harness Java class name.
    #[serde(default)]
    pub harness_class_name: Option<String>,
    /// Path to write or load the Java harness `.java` file.
    #[serde(default)]
    pub harness_path: Option<String>,
    /// Allow overwriting an existing `harness_path` during `scaffold`.
    #[serde(default)]
    pub overwrite: bool,
    /// Parameter schema list for `scaffold` or typed encoding on `call`.
    #[serde(default)]
    pub params: Vec<UnidbgParamSchema>,
    /// Environment profile overrides for `scaffold`.
    #[serde(default)]
    pub env_profile: Option<UnidbgEnvProfileParam>,
    /// Explicit Unidbg checkout path override.
    #[serde(default)]
    pub unidbg_home: Option<String>,
    /// Explicit isolated JDK 8 home override (never mutates global Java).
    #[serde(default)]
    pub jdk8_home: Option<String>,
    /// Runtime session ID (for `call` / `stop` or explicit ID on `launch`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Tool name to invoke on the loopback Unidbg MCP server (`action == "call"`).
    #[serde(default)]
    pub tool_name: Option<String>,
    /// Raw or typed arguments map for `action == "call"`.
    #[serde(default)]
    pub arguments: BTreeMap<String, Value>,
    /// Optional workflow ID to associate with the registered runtime session.
    #[serde(default)]
    pub workflow_id: Option<String>,
    #[serde(default = "d_timeout_secs")]
    pub timeout_secs: u64,
}

struct ManagedUnidbgProcess {
    session_id: String,
    host: String,
    port: u16,
    sse_url: String,
    harness_path: String,
    process: RunningProcess,
}

#[derive(Default)]
struct UnidbgProcessStore(Mutex<BTreeMap<String, ManagedUnidbgProcess>>);

fn process_store(ctx: &mut Ctx<'_>) -> Arc<UnidbgProcessStore> {
    if let Some(s) = ctx.session.ext.get::<UnidbgProcessStore>() {
        return s;
    }
    let s = Arc::new(UnidbgProcessStore::default());
    ctx.session.ext.insert(Arc::clone(&s));
    s
}

fn parse_param_type(raw: &str) -> Result<UnidbgParamType, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "string" => Ok(UnidbgParamType::String),
        "bytes" | "byte[]" => Ok(UnidbgParamType::Bytes),
        "int" => Ok(UnidbgParamType::Int),
        "long" => Ok(UnidbgParamType::Long),
        "boolean" | "bool" => Ok(UnidbgParamType::Boolean),
        "int[]" => Ok(UnidbgParamType::IntArray),
        "short[]" => Ok(UnidbgParamType::ShortArray),
        "float[]" => Ok(UnidbgParamType::FloatArray),
        "double[]" => Ok(UnidbgParamType::DoubleArray),
        "string[]" => Ok(UnidbgParamType::StringArray),
        "object[]" => Ok(UnidbgParamType::ObjectArray),
        "context" => Ok(UnidbgParamType::Context),
        "object" => Ok(UnidbgParamType::Object),
        other => Err(ToolError::invalid(format!("Unsupported Unidbg parameter type '{other}'"))),
    }
}

fn unidbg_emulate(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UnidbgEmulateParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let proc_env = current_process_env();
    let explicit_unidbg = p.unidbg_home.as_deref().map(Path::new);
    let explicit_jdk8 = p.jdk8_home.as_deref().map(Path::new);

    match p.action {
        UnidbgAction::Status => {
            let env_status =
                inspect_unidbg_environment(&store_dir, &managed_env, explicit_unidbg, explicit_jdk8, &proc_env, ctx.session.settings.engines.only_configured);
            let sessions: Vec<Value> = RuntimeSessionRegistry::list_read_only(ctx.session, None)?
                .into_iter()
                .filter(|r| r.kind == RuntimeSessionKind::Unidbg)
                .map(|r| {
                    json!({
                        "session_id": r.id,
                        "status": r.status,
                        "target": r.target_summary,
                        "connection": r.connection,
                        "events": r.events.len(),
                    })
                })
                .collect();
            let store = process_store(ctx);
            let live_handles: Vec<Value> = {
                let mut guard = store.0.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .values_mut()
                    .map(|h| {
                        json!({
                            "session_id": h.session_id,
                            "pid": h.process.pid(),
                            "host": h.host,
                            "port": h.port,
                            "sse_url": h.sse_url,
                            "harness_path": h.harness_path,
                            "finished": h.process.is_finished(),
                        })
                    })
                    .collect()
            };
            Ok(ToolOutput::Value(json!({
                "action": "status",
                "environment": env_status,
                "live_processes": live_handles,
                "registered_sessions": sessions,
            })))
        }
        UnidbgAction::Scaffold => {
            // Strictly enforce loopback host & port before generating anything.
            let _ = validate_loopback_host(&p.host)?;
            let port = validate_port(p.port)?;
            let target_path = p.target_path.as_deref().ok_or_else(|| ToolError::invalid("action=scaffold requires `target_path`"))?;
            let kind = match p.kind.as_deref().unwrap_or("jni").to_ascii_lowercase().as_str() {
                "jni" | "android" => UnidbgTargetKind::Jni,
                "ipa" | "ios" => UnidbgTargetKind::Ipa,
                other => return Err(ToolError::invalid(format!("Unsupported Unidbg target kind '{other}' (use 'jni' or 'ipa')"))),
            };
            let arch = match p.arch.as_deref().unwrap_or("arm64").to_ascii_lowercase().as_str() {
                "arm64" | "aarch64" => UnidbgArch::Arm64,
                "arm32" | "armeabi-v7a" | "arm" => UnidbgArch::Arm32,
                other => return Err(ToolError::invalid(format!("Unsupported Unidbg arch '{other}' (use 'arm64' or 'arm32')"))),
            };
            let backend = match p.backend.as_deref().unwrap_or("unicorn2").to_ascii_lowercase().as_str() {
                "unicorn2" | "unicorn" => UnidbgBackend::Unicorn2,
                "dynarmic" => UnidbgBackend::Dynarmic,
                other => return Err(ToolError::invalid(format!("Unsupported Unidbg backend '{other}' (use 'unicorn2' or 'dynarmic')"))),
            };

            let mut harness_params = Vec::with_capacity(p.params.len());
            for item in &p.params {
                harness_params.push(UnidbgHarnessParam {
                    name: item.name.clone(),
                    param_type: parse_param_type(&item.param_type)?,
                    class_name: item.class_name.clone(),
                    default_value: item.default_value.clone(),
                });
            }
            let env_profile = p.env_profile.as_ref().map(|e| UnidbgEnvProfile {
                package_name: e.package_name.clone(),
                app_name: e.app_name.clone(),
                files_dir: e.files_dir.clone(),
                cache_dir: e.cache_dir.clone(),
                api_level: e.api_level,
                properties: e.properties.clone(),
            });

            let source = generate_unidbg_harness(&UnidbgHarnessOptions {
                kind,
                target_path: target_path.to_string(),
                entry: p.entry.clone(),
                class_name: p.class_name.clone(),
                method_signature: p.method_signature.clone(),
                is_static: p.is_static,
                call_on_load: p.call_on_load,
                arch,
                backend,
                host: p.host.clone(),
                port,
                harness_class_name: p.harness_class_name.clone(),
                params: harness_params,
                apk_path: p.apk_path.clone(),
                api_level: p.api_level,
                env_profile,
            })?;

            let written_path = if let Some(out_str) = p.harness_path.as_deref() {
                let out_path = Path::new(out_str);
                if out_path.exists() && !p.overwrite {
                    return Err(ToolError::invalid(format!(
                        "Harness file '{}' already exists; pass `overwrite: true` or choose a new path",
                        out_path.display()
                    )));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
                }
                write_atomic(out_path, source.as_bytes())?;
                Some(out_path.display().to_string())
            } else {
                None
            };

            let sha = sha256_hex(source.as_bytes());
            let sse_url = sse_endpoint_url(&p.host, port)?;
            let result = json!({
                "action": "scaffold",
                "target_path": target_path,
                "harness_path": written_path,
                "harness_sha256": sha,
                "loopback_host": p.host,
                "port": port,
                "sse_url": sse_url,
                "source": source,
            });
            let subject = Subject { kind: "native".into(), sha256: Some(sha.clone()), name: Some(target_path.to_string()) };
            let ev = EvidenceBuilder::new("unidbg_emulate", subject, Environment::builtin(ctx.session.clean_room()))
                .authority(Authority::OurRun)
                .confidence(Confidence::Observed)
                .result(result)
                .summary(format!("Generated loopback-guarded Unidbg harness for {target_path} ({sse_url})."))
                .coverage(Coverage::complete(1))
                .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        UnidbgAction::Launch => {
            let _ = validate_loopback_host(&p.host)?;
            let port = validate_port(p.port)?;
            let sse_url = sse_endpoint_url(&p.host, port)?;
            let harness_str = p.harness_path.as_deref().ok_or_else(|| ToolError::invalid("action=launch requires `harness_path`"))?;
            let harness_path = Path::new(harness_str);
            if !harness_path.is_file() {
                return Err(ToolError::new(ErrorCode::NotFound, format!("Harness file not found: {}", harness_path.display())));
            }

            let jdk8 = resolve_unidbg_jdk8(&store_dir, &managed_env, explicit_jdk8, &proc_env, ctx.session.settings.engines.only_configured)?;
            let Some(unidbg_dir) = locate_unidbg_dir(&store_dir, &managed_env, explicit_unidbg, &proc_env, ctx.session.settings.engines.only_configured) else {
                return Err(ToolError::new(ErrorCode::EngineMissing, "Unidbg checkout not found. Set UNIDBG_HOME or provision it via `setup_install_plan`."));
            };
            let is_ios = p.kind.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("ipa") || k.eq_ignore_ascii_case("ios"));
            check_unidbg_launch_prerequisites(&unidbg_dir, is_ios).map_err(|msg| ToolError::new(ErrorCode::EngineMissing, msg))?;

            let classes_dir = harness_path.parent().unwrap_or_else(|| Path::new(".")).join(".unidbg-classes");
            std::fs::create_dir_all(&classes_dir).map_err(|e| ToolError::io(classes_dir.display(), e))?;
            let cp = assemble_unidbg_classpath(&unidbg_dir, is_ios, Some(&classes_dir));
            let isolated_env = build_isolated_jdk8_env(&jdk8, proc_env.get("PATH").map(String::as_str));

            let Some(javac_bin) = &jdk8.javac_bin else {
                return Err(ToolError::new(ErrorCode::EngineMissing, "Isolated JDK 8 is missing `javac`"));
            };
            let mut comp = Process::new(javac_bin)
                .args(["-encoding", "UTF-8", "-cp", &cp, "-d"])
                .arg(&classes_dir)
                .arg(harness_path)
                .timeout(Duration::from_secs(60))
                .label("unidbg:javac");
            for (k, v) in &isolated_env {
                comp = comp.env(k, v);
            }
            let comp_out = comp.run()?;
            if !comp_out.success {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Failed compiling Unidbg harness: {}", comp_out.end_text())));
            }

            let main_class = p
                .harness_class_name
                .clone()
                .or_else(|| harness_path.file_stem().and_then(|s| s.to_str()).map(str::to_string))
                .ok_or_else(|| ToolError::invalid("Could not determine Java main class name from harness_path"))?;

            let mut run_proc = Process::new(&jdk8.java_bin)
                .args([&format!("-Dunidbg.mcp.host={}", p.host), "-cp", &cp, &main_class])
                .cwd(&unidbg_dir)
                .timeout(Duration::from_secs(3600))
                .label(format!("unidbg:{main_class}"));
            for (k, v) in &isolated_env {
                run_proc = run_proc.env(k, v);
            }
            let running = run_proc.spawn()?;
            let pid = running.pid();

            let rec = RuntimeSessionRegistry::register(
                ctx.session,
                RegisterRuntimeSessionInput {
                    id: p.session_id.clone(),
                    name: Some(format!("unidbg:{main_class}")),
                    kind: RuntimeSessionKind::Unidbg,
                    target_summary: p.target_path.clone().unwrap_or_else(|| harness_str.to_string()),
                    target_details: json!({
                        "harness_path": harness_str,
                        "main_class": main_class,
                        "jdk8_home": jdk8.home.display().to_string(),
                    }),
                    connection: json!({
                        "transport": "sse_mcp",
                        "host": p.host,
                        "port": port,
                        "sse_url": sse_url,
                        "pid": pid,
                    }),
                    recovery_hints: Some(RuntimeSessionRecoveryHint {
                        restore_tool: "unidbg_emulate".into(),
                        restore_action: "launch".into(),
                        restore_params: json!({ "action": "launch", "harness_path": harness_str, "host": p.host, "port": port }),
                        instructions: vec!["Re-launch the Unidbg harness with isolated JDK 8 on loopback.".into()],
                        prerequisites: vec!["jdk8".into(), "unidbg".into()],
                        install_hint: Some("Run `setup_install_plan` for `unidbg`.".into()),
                    }),
                    stale_timeout_sec: Some(300),
                    max_event_capacity: Some(256),
                    workflow_id: p.workflow_id.clone(),
                    step_id: None,
                    metadata: Some(json!({ "backend": p.backend.as_deref().unwrap_or("unicorn2") })),
                },
                None,
            )?;

            let _ = RuntimeSessionRegistry::push_events(
                ctx.session,
                &rec.id,
                vec![DynamicEventInput {
                    source: DynamicEventSource::Unidbg,
                    kind: DynamicEventKind::Lifecycle,
                    channel: Some("launch".into()),
                    target: Some(main_class.clone()),
                    payload: Some(json!({"pid": pid, "sse_url": sse_url})),
                    raw: None,
                    metadata: None,
                }],
                None,
            );

            let store = process_store(ctx);
            store.0.lock().unwrap_or_else(PoisonError::into_inner).insert(
                rec.id.clone(),
                ManagedUnidbgProcess {
                    session_id: rec.id.clone(),
                    host: p.host.clone(),
                    port,
                    sse_url: sse_url.clone(),
                    harness_path: harness_str.to_string(),
                    process: running,
                },
            );

            Ok(ToolOutput::Value(json!({
                "action": "launch",
                "session_id": rec.id,
                "pid": pid,
                "host": p.host,
                "port": port,
                "sse_url": sse_url,
                "jdk8_home": jdk8.home.display().to_string(),
                "session": rec,
            })))
        }
        UnidbgAction::Call => {
            let _ = validate_loopback_host(&p.host)?;
            let port = validate_port(p.port)?;
            let tool_name =
                p.tool_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| ToolError::invalid("action=call requires `tool_name`"))?;

            // Encode typed arguments according to `params` schema when supplied.
            let schema_map: BTreeMap<&str, UnidbgParamType> =
                p.params.iter().map(|s| parse_param_type(&s.param_type).map(|t| (s.name.as_str(), t))).collect::<Result<_, _>>()?;
            let mut encoded_args = serde_json::Map::new();
            for (k, v) in &p.arguments {
                if let Some(&ty) = schema_map.get(k.as_str()) {
                    let wire = encode_typed_arg(ty, v)?;
                    encoded_args.insert(k.clone(), Value::String(wire));
                } else {
                    encoded_args.insert(k.clone(), v.clone());
                }
            }
            let args_val = Value::Object(encoded_args);
            let resp = call_loopback_mcp_tool(&p.host, port, tool_name, &args_val, Duration::from_secs(p.timeout_secs.clamp(5, 300)))?;

            if let Some(sid) = p.session_id.as_deref() {
                let _ = RuntimeSessionRegistry::heartbeat(ctx.session, sid, Some(RuntimeSessionStatus::Active), None);
                let _ = RuntimeSessionRegistry::push_events(
                    ctx.session,
                    sid,
                    vec![DynamicEventInput {
                        source: DynamicEventSource::Unidbg,
                        kind: DynamicEventKind::Trace,
                        channel: Some("mcp_call".into()),
                        target: Some(tool_name.to_string()),
                        payload: Some(json!({"arguments": args_val, "response": resp})),
                        raw: None,
                        metadata: None,
                    }],
                    None,
                );
            }

            Ok(ToolOutput::Value(json!({
                "action": "call",
                "host": p.host,
                "port": port,
                "tool_name": tool_name,
                "encoded_arguments": args_val,
                "response": resp,
            })))
        }
        UnidbgAction::Stop => {
            let sid = p.session_id.as_deref().ok_or_else(|| ToolError::invalid("action=stop requires `session_id`"))?;
            let store = process_store(ctx);
            let removed = store.0.lock().unwrap_or_else(PoisonError::into_inner).remove(sid);
            let killed_pid = if let Some(mut handle) = removed {
                let pid = handle.process.pid();
                let _ = handle.process.kill_and_wait(Duration::from_secs(3));
                Some(pid)
            } else {
                None
            };
            let _ = RuntimeSessionRegistry::heartbeat(ctx.session, sid, Some(RuntimeSessionStatus::Closed), None);
            let _ = RuntimeSessionRegistry::push_events(
                ctx.session,
                sid,
                vec![DynamicEventInput {
                    source: DynamicEventSource::Unidbg,
                    kind: DynamicEventKind::Lifecycle,
                    channel: Some("stop".into()),
                    target: Some(sid.to_string()),
                    payload: Some(json!({"killed_pid": killed_pid})),
                    raw: None,
                    metadata: None,
                }],
                None,
            );
            Ok(ToolOutput::Value(json!({
                "action": "stop",
                "session_id": sid,
                "stopped": true,
                "killed_pid": killed_pid,
            })))
        }
    }
}
