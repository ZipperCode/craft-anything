//! Native IDA four-layer inspection (`ida_inspect`), upstream native MCP session manager
//! (`native_mcp_session`), and strict canonical-selector radare2 inspection (`r2_inspect`).
//!
//! All three tools are Deep-mode only (excluded from `clean_room.rs`) and declare honest `Effects`.

use super::vmp_tools::parse_u64_address;
use crate::runtime_sessions::{
    DynamicEventInput, DynamicEventKind, DynamicEventSource, RegisterRuntimeSessionInput, RuntimeSessionKind, RuntimeSessionRegistry, RuntimeSessionStatus,
};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::{CapabilityProbeContext, RuntimeObservation};
use craft_anything_engines::ida::{
    DEFAULT_IDA_WORKER_TIMEOUT, DEFAULT_IDALIB_PROBE_TIMEOUT, IdaProbeRequest, IdaWorkerRequest, probe_four_layers, run_ida_worker_oneshot,
};
use craft_anything_engines::mcp_client::{
    ManagedNativeMcpSession, NativeMcpBackend, Server, ServerCommand, ServerUrl, X64DBG_REMOTE_ZMQ_WARNING, discover_native_mcp_backend,
    normalize_x64dbg_host_path,
};
use craft_anything_engines::native_workers::{DEFAULT_ARTIFACT_SPILL_BYTES, spill_large_text_artifact};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "ida_inspect",
            title: "IDA Pro 4-layer backend status & headless idalib inspection",
            summary: "Inspect IDA Pro's four independent layers (`gui_app`, `idalib_runtime`, `local_database`, optional `mcp_bridge` — bridge absence never marks IDA absent) and run headless `idalib` inspection (`status` / `inspect` / `decompile` / `functions` / `xrefs` / `strings` / `disasm`). Returns exact per-layer diagnostics when a backend is missing and spills large output to `.cany/artifacts/ida/`.",
            beginner: "Check IDA Pro backend layers or query disassembly, Hex-Rays pseudocode, functions, and xrefs via idalib.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE | Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<IdaInspectParams>,
            run: ida_inspect,
        },
        ToolSpec {
            id: "native_mcp_session",
            title: "Native debugger/decompiler MCP sessions (x64dbg / Ghidra / radare2)",
            summary: "Discover, connect, inspect, amicably disconnect, and project coordinates across `x64dbg-mcp`, `ghidra-mcp`, and `r2mcp` sessions (`connect` / `status` / `list` / `disconnect` / `locate`). Records 5-layer observable readiness, links with `RuntimeSessionRegistry`, enforces friendly detach (never kills host debugger/target), warns about unauthenticated x64dbg remote ZeroMQ, and computes checked unsigned 64-bit `locate` projections marked `source: \"supplied\"`.",
            beginner: "Manage x64dbg/Ghidra/r2 MCP sessions or calculate `<module>+0x<RVA> -> static:0x<VA>` address mappings.",
            toolset: Toolset::Runtime,
            effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::ACCESSES_NETWORK | Effects::EXECUTES_FOREIGN_CODE,
            requires: Requires::Nothing,
            input_schema: schema_of::<NativeMcpSessionParams>,
            run: native_mcp_session,
        },
        ToolSpec {
            id: "r2_inspect",
            title: "Canonical radare2 / Rizin binary inspection",
            summary: "Inspect native binaries with radare2 (`info` / `sections` / `imports` / `exports` / `strings` / `functions` / `xrefs` / `disasm` / `decompile`). Strictly accepts canonical selectors (`symbol`, `address`, `target`) and rejects unknown aliases (such as `function`/`func`/`fn`) with structured errors; faithfully echoes `details.reference` / `details.target` and sets `reference_defaulted: true` when falling back to `entry0`.",
            beginner: "Query radare2 disassembly, xrefs, symbols, and sections with strict canonical selectors.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS,
            requires: Requires::Nothing,
            input_schema: schema_of::<R2InspectParams>,
            run: r2_inspect,
        },
    ]
}

fn artifact_root_for(ctx: &Ctx<'_>, subdir: &str) -> PathBuf {
    if let Some(proj) = &ctx.session.project { proj.root.join("artifacts").join(subdir) } else { ctx.session.config_dir().join("artifacts").join(subdir) }
}

// ---------------------------------------------------------------------------
// 1. ida_inspect
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdaInspectAction {
    Status,
    Inspect,
    Decompile,
    Functions,
    Xrefs,
    Strings,
    Disasm,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdaInspectParams {
    pub action: IdaInspectAction,
    /// Target binary or `.i64`/`.idb` file path (required for non-`status` actions; optional for `status` to probe L3 local DB).
    #[serde(default)]
    pub path: Option<String>,
    /// Target symbol name or `0x`-prefixed address (required for `decompile`, `xrefs`, `disasm`).
    #[serde(default)]
    pub target: Option<String>,
    /// Optional regex pattern filter for `functions` or `strings`.
    #[serde(default)]
    pub pattern: Option<String>,
    /// Optional explicit Python interpreter path for `idalib` probing/execution.
    #[serde(default)]
    pub python_path: Option<String>,
    /// Optional explicit IDA MCP bridge URL for L4 status detection.
    #[serde(default)]
    pub mcp_url: Option<String>,
    /// Skip live Python subprocess probe during `status` (default false).
    #[serde(default)]
    pub skip_idalib_probe: bool,
    /// Run IDA auto-analysis on open when opening a raw binary (default true).
    #[serde(default = "d_true")]
    pub auto_analysis: bool,
    /// Pagination offset (default 0).
    #[serde(default)]
    pub offset: usize,
    /// Pagination limit (default 100).
    #[serde(default = "d_ida_limit")]
    pub limit: usize,
    /// Timeout in seconds (5..=600, default 120).
    #[serde(default = "d_ida_timeout")]
    pub timeout: u64,
}

fn d_true() -> bool {
    true
}
fn d_ida_limit() -> usize {
    100
}
fn d_ida_timeout() -> u64 {
    120
}

fn ida_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: IdaInspectParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
    let target_path = p.path.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(Path::new);
    let explicit_py = p.python_path.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(Path::new);

    let probe_req = IdaProbeRequest {
        os: std::env::consts::OS,
        store_dir: &store_dir,
        overrides: &ctx.session.settings.engines.tools,
        managed_env: &managed_env,
        process_env: &process_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        target_path,
        explicit_python: explicit_py,
        explicit_mcp_url: p.mcp_url.as_deref(),
        only_configured: ctx.session.settings.engines.only_configured,
        probe_timeout: DEFAULT_IDALIB_PROBE_TIMEOUT,
        run_idalib_probe: !p.skip_idalib_probe,
    };

    let layers = probe_four_layers(
        &probe_req,
        Some({
            let c = ctx.cancel.clone();
            Arc::new(move || c.is_cancelled())
        }),
    );

    if p.action == IdaInspectAction::Status {
        let body = json!({
            "action": "status",
            "layers": layers,
        });
        let ev = EvidenceBuilder::new(
            "ida_inspect",
            Subject { kind: "native".into(), sha256: None, name: Some(("ida").into()) },
            Environment::builtin(ctx.session.clean_room()),
        )
        .summary(format!(
            "IDA 4-layer status: mode={:?}, gui={}, idalib={}, local_db={}, mcp_bridge={}",
            layers.effective_mode, layers.gui_app.installed, layers.idalib_runtime.ready, layers.local_database.present, layers.mcp_bridge.configured
        ))
        .result(body)
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .coverage(Coverage::complete(1))
        .build()?;
        return Ok(ToolOutput::evidence(ev));
    }

    let path =
        target_path.ok_or_else(|| ToolError::invalid(format!("`ida_inspect` action `{:?}` requires non-empty `path` (binary or .i64/.idb).", p.action)))?;
    if !path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Target path '{}' does not exist.", path.display())));
    }

    // Validate required `target` selector for targeted operations.
    if matches!(p.action, IdaInspectAction::Decompile | IdaInspectAction::Xrefs | IdaInspectAction::Disasm)
        && p.target.as_deref().map(str::trim).is_none_or(str::is_empty)
    {
        return Err(ToolError::invalid(format!("`ida_inspect` action `{:?}` requires non-empty `target` (symbol name or `0x`-prefixed address).", p.action)));
    }

    // Check headless idalib readiness; if absent, return exact 4-layer diagnostics (never conflating missing MCP bridge with missing IDA).
    let Some(python_bin) = layers.idalib_runtime.selected_python.as_deref() else {
        return Err(ToolError::new(
            ErrorCode::EngineMissing,
            format!(
                "Headless idalib runtime is not ready (effective_mode={:?}): {}",
                layers.effective_mode, layers.idalib_runtime.diagnostic
            ),
        )
        .with_remediation("Install/activate IDA Pro 9+ idalib (`idapro` and `ida_domain`) in your configured Python runtime, or inspect `details.layers` for per-layer diagnostics.")
        .with_details(json!({
            "action": p.action,
            "layers": layers,
        })));
    };

    let (method, op_params) = match p.action {
        IdaInspectAction::Status => return Err(ToolError::new(ErrorCode::Internal, "status action already handled")),
        IdaInspectAction::Inspect => ("overview", json!({})),
        IdaInspectAction::Decompile => ("decompile", json!({"target": p.target})),
        IdaInspectAction::Functions => ("functions", json!({"pattern": p.pattern, "offset": p.offset, "limit": p.limit})),
        IdaInspectAction::Xrefs => ("xrefs", json!({"target": p.target})),
        IdaInspectAction::Strings => ("strings", json!({"pattern": p.pattern, "offset": p.offset, "limit": p.limit})),
        IdaInspectAction::Disasm => ("disasm", json!({"target": p.target})),
    };

    let idadir = process_env.get("IDADIR").map(String::as_str).or(layers.gui_app.install_dir.as_deref());
    let timeout = Duration::from_secs(p.timeout.clamp(5, 600)).min(DEFAULT_IDA_WORKER_TIMEOUT.max(Duration::from_secs(p.timeout.clamp(5, 600))));
    let result = run_ida_worker_oneshot(IdaWorkerRequest {
        store_dir: &store_dir,
        python_bin: Path::new(python_bin),
        idadir,
        target_path: path,
        method,
        params: &op_params,
        auto_analysis: p.auto_analysis,
        timeout,
        cancel: Some({
            let c = ctx.cancel.clone();
            Arc::new(move || c.is_cancelled())
        }),
    })?;

    // Spill large text results (e.g., long Hex-Rays pseudocode or disassembly) to `.cany/artifacts/ida/`.
    let rendered = serde_json::to_string_pretty(&result).unwrap_or_default();
    let art_dir = artifact_root_for(ctx, "ida");
    let spill =
        spill_large_text_artifact(&art_dir, &format!("ida_{method}_{}.json", &sha256_hex(rendered.as_bytes())[..12]), &rendered, DEFAULT_ARTIFACT_SPILL_BYTES)?;
    let body = json!({
        "action": p.action,
        "target_path": path.display().to_string(),
        "layers": layers,
        "result": if spill.spilled { Value::Null } else { result },
        "artifact_summary": spill,
    });
    let ev = EvidenceBuilder::new(
        "ida_inspect",
        Subject { kind: "native".into(), sha256: Some(sha256_hex(path.to_string_lossy().as_bytes())), name: Some(path.display().to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary(format!("IDA idalib `{method}` completed for {}", path.display()))
    .result(body)
    .authority(Authority::OutsideService)
    .confidence(Confidence::Observed)
    .coverage(Coverage::complete(1))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------
// 2. native_mcp_session
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NativeMcpAction {
    Connect,
    Status,
    List,
    Disconnect,
    Locate,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeMcpSessionParams {
    pub action: NativeMcpAction,
    /// Upstream native MCP service (`x64dbg`, `x64dbg-mcp`, `ghidra`, `ghidra-mcp`, `radare2`, `r2mcp`).
    #[serde(default)]
    pub service: Option<String>,
    /// Owned runtime session ID (for `status` / `disconnect`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional Streamable HTTP / remote MCP URL (e.g. `http://127.0.0.1:8765/mcp` or `https://...`).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Explicit remote mode flag (triggers ZeroMQ security advisory on `x64dbg`).
    #[serde(default)]
    pub remote_mode: bool,
    /// Remote host (for `x64dbg` ZeroMQ remote mode).
    #[serde(default)]
    pub host: Option<String>,
    /// Remote REQ/REP port (`1..=65535`, for `x64dbg` ZeroMQ remote mode).
    #[serde(default)]
    pub req_rep_port: Option<u16>,
    /// Target binary path (for `x64dbg`, MUST preserve Windows host absolute path format `C:\...`).
    #[serde(default)]
    pub target: Option<String>,
    /// Connection timeout in seconds (default 20).
    #[serde(default = "d_mcp_timeout")]
    pub timeout: u64,
    // -- locate fields --
    /// Module label used in canonical locator `<module>+0x<RVA> -> static:0x<VA>`.
    #[serde(default)]
    pub module: Option<String>,
    /// Supplied runtime virtual address (unsigned u64 string/number; required for `locate`).
    #[serde(default)]
    pub runtime_address: Option<Value>,
    /// Supplied runtime module base address (unsigned u64 string/number; required for `locate`).
    #[serde(default)]
    pub module_base: Option<Value>,
    /// Optional supplied static image base (unsigned u64 string/number; computes `static_address = static_base + RVA`).
    #[serde(default)]
    pub static_base: Option<Value>,
}

fn d_mcp_timeout() -> u64 {
    20
}

/// Pure unsigned 64-bit checked coordinate projection for `native_mcp_session` `locate`.
///
/// Strictly enforces:
/// - `RVA = runtime_address.checked_sub(module_base)` (rejects underflow)
/// - `static_address = static_base.checked_add(RVA)` (rejects u64 overflow)
/// - Always tags `source = "supplied"`, `evidence_verified = false`, `is_file_offset = false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppliedLocateProjection {
    pub module: String,
    pub runtime_address: String,
    pub module_base: String,
    pub rva: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_address: Option<String>,
    pub locator: String,
    pub source: String,
    pub evidence_verified: bool,
    pub is_file_offset: bool,
    pub notice: String,
}

pub fn compute_supplied_locate(
    module: Option<&str>,
    runtime_address_raw: &Value,
    module_base_raw: &Value,
    static_base_raw: Option<&Value>,
) -> Result<SuppliedLocateProjection, ToolError> {
    let runtime_addr = parse_u64_address(runtime_address_raw, "runtime_address")?;
    let module_base = parse_u64_address(module_base_raw, "module_base")?;
    let rva = runtime_addr.checked_sub(module_base).ok_or_else(|| {
        ToolError::invalid(format!("Unsigned u64 underflow in locate: runtime_address (0x{runtime_addr:x}) < module_base (0x{module_base:x}).")).with_details(
            json!({
                "reason": "underflow",
                "runtime_address": format!("0x{runtime_addr:x}"),
                "module_base": format!("0x{module_base:x}"),
            }),
        )
    })?;

    let (static_base_hex, static_addr_hex) = match static_base_raw {
        Some(sb_raw) => {
            let sb = parse_u64_address(sb_raw, "static_base")?;
            let static_va = sb.checked_add(rva).ok_or_else(|| {
                ToolError::invalid(format!("Unsigned u64 overflow in locate: static_base (0x{sb:x}) + RVA (0x{rva:x}) exceeds u64::MAX.")).with_details(json!({
                    "reason": "overflow",
                    "static_base": format!("0x{sb:x}"),
                    "rva": format!("0x{rva:x}"),
                }))
            })?;
            (Some(format!("0x{sb:x}")), Some(format!("0x{static_va:x}")))
        }
        None => (None, None),
    };

    let mod_name = module.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("module").to_string();
    let locator = match &static_addr_hex {
        Some(sva) => format!("{mod_name}+0x{rva:x} -> static:{sva}"),
        None => format!("{mod_name}+0x{rva:x}"),
    };

    Ok(SuppliedLocateProjection {
        module: mod_name,
        runtime_address: format!("0x{runtime_addr:x}"),
        module_base: format!("0x{module_base:x}"),
        rva: format!("0x{rva:x}"),
        static_base: static_base_hex,
        static_address: static_addr_hex,
        locator,
        source: "supplied".to_string(),
        evidence_verified: false,
        is_file_offset: false,
        notice: "Coordinate projection computed purely from caller-supplied unsigned 64-bit addresses (`source: supplied`, `evidence_verified: false`). This is an arithmetic VA/RVA mapping, NOT an empirically verified runtime observation or physical file offset.".to_string(),
    })
}

/// Live in-memory native MCP session table held on `Session::ext`.
#[derive(Default)]
struct LiveNativeMcpTable {
    sessions: BTreeMap<String, ManagedNativeMcpSession>,
}

type LiveNativeMcpSlot = Mutex<LiveNativeMcpTable>;

fn live_mcp_slot(ctx: &mut Ctx<'_>) -> Arc<LiveNativeMcpSlot> {
    if let Some(slot) = ctx.session.ext.get::<LiveNativeMcpSlot>() {
        slot
    } else {
        let slot = Arc::new(Mutex::new(LiveNativeMcpTable::default()));
        ctx.session.ext.insert(Arc::clone(&slot));
        slot
    }
}

fn session_kind_for(backend: NativeMcpBackend) -> RuntimeSessionKind {
    match backend {
        NativeMcpBackend::X64dbgMcp => RuntimeSessionKind::Dap,
        NativeMcpBackend::GhidraMcp => RuntimeSessionKind::Ghidra,
        NativeMcpBackend::R2Mcp => RuntimeSessionKind::Generic,
    }
}

fn event_source_for(backend: NativeMcpBackend) -> DynamicEventSource {
    match backend {
        NativeMcpBackend::X64dbgMcp => DynamicEventSource::Dap,
        NativeMcpBackend::GhidraMcp => DynamicEventSource::Ghidra,
        NativeMcpBackend::R2Mcp => DynamicEventSource::Custom,
    }
}

fn native_mcp_session(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NativeMcpSessionParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();

    match p.action {
        NativeMcpAction::Locate => {
            let rt_raw = p.runtime_address.as_ref().ok_or_else(|| ToolError::invalid("`native_mcp_session` action `locate` requires `runtime_address`."))?;
            let mb_raw = p.module_base.as_ref().ok_or_else(|| ToolError::invalid("`native_mcp_session` action `locate` requires `module_base`."))?;
            let proj = compute_supplied_locate(p.module.as_deref(), rt_raw, mb_raw, p.static_base.as_ref())?;
            let ev = EvidenceBuilder::new(
                "native_mcp_session",
                Subject { kind: "native".into(), sha256: None, name: Some(("native_mcp_locate").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Supplied coordinate projection: {} (source=supplied, unverified)", proj.locator))
            .result(json!({
                "action": "locate",
                "mapping": proj,
            }))
            .authority(Authority::Reasoning)
            .confidence(Confidence::Inferred)
            .coverage(Coverage::complete(1))
            .limitation(Limitation::new(
                "supplied_coordinates",
                "Arithmetic projection from caller-supplied values; not empirically verified execution or physical file offset.",
            ))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        NativeMcpAction::Status | NativeMcpAction::List => {
            let slot = live_mcp_slot(ctx);
            let probe_ctx = CapabilityProbeContext {
                os: std::env::consts::OS,
                arch: std::env::consts::ARCH,
                store_dir: &store_dir,
                overrides: &ctx.session.settings.engines.tools,
                managed_env: &managed_env,
                process_env: &process_env,
                workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
                only_configured: ctx.session.settings.engines.only_configured,
                runtime_observations: BTreeMap::new(),
            };
            let live_obs: BTreeMap<NativeMcpBackend, RuntimeObservation> = {
                let guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .sessions
                    .iter()
                    .map(|(sid, sess)| {
                        (
                            sess.backend,
                            RuntimeObservation {
                                transport_connected: sess.layers.transport_connected,
                                target_matched: sess.layers.target_matched,
                                executed_verified: sess.layers.executed_verified,
                                session_id: Some(sid.clone()),
                                target_label: sess.target_label.clone(),
                                evidence_count: sess.discovered_tools.len(),
                            },
                        )
                    })
                    .collect()
            };

            let backends: Vec<NativeMcpBackend> = match p.service.as_deref() {
                Some(raw) => vec![
                    NativeMcpBackend::parse(raw)
                        .ok_or_else(|| ToolError::invalid(format!("Unknown native MCP service '{raw}'; supported: x64dbg-mcp, ghidra-mcp, r2mcp.")))?,
                ],
                None => NativeMcpBackend::ALL.to_vec(),
            };

            let services: Vec<Value> = backends
                .into_iter()
                .map(|b| {
                    let disc = discover_native_mcp_backend(b, &probe_ctx, p.endpoint.as_deref(), p.remote_mode, live_obs.get(&b));
                    json!(disc)
                })
                .collect();

            let registry_sessions = RuntimeSessionRegistry::list(ctx.session, None, None, None)?
                .into_iter()
                .filter(|r| r.metadata.as_ref().and_then(|m| m.get("managed_by")).and_then(Value::as_str) == Some("native_mcp_session"))
                .collect::<Vec<_>>();

            let body = json!({
                "action": p.action,
                "services": services,
                "sessions": registry_sessions,
            });
            let ev = EvidenceBuilder::new(
                "native_mcp_session",
                Subject { kind: "native".into(), sha256: None, name: Some(("native_mcp_session").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Native MCP status: {} service(s) probed, {} tracked session(s)", services.len(), registry_sessions.len()))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        NativeMcpAction::Connect => {
            let service_raw = p
                .service
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`native_mcp_session` action `connect` requires `service` (`x64dbg-mcp`, `ghidra-mcp`, or `r2mcp`)."))?;
            let backend = NativeMcpBackend::parse(service_raw)
                .ok_or_else(|| ToolError::invalid(format!("Unknown native MCP service '{service_raw}'; supported: x64dbg-mcp, ghidra-mcp, r2mcp.")))?;

            if let Some(port) = p.req_rep_port
                && port == 0
            {
                return Err(ToolError::invalid("`req_rep_port` must be in 1..=65535."));
            }

            // Preserve Windows host absolute path format for x64dbg targets.
            let normalized_target = if let Some(tgt) = p.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if backend == NativeMcpBackend::X64dbgMcp { Some(normalize_x64dbg_host_path(tgt)?) } else { Some(tgt.to_string()) }
            } else {
                None
            };

            let is_remote = p.remote_mode || p.host.is_some() || p.req_rep_port.is_some() || (backend == NativeMcpBackend::X64dbgMcp && !cfg!(windows));
            let mut advisories = Vec::new();
            if backend == NativeMcpBackend::X64dbgMcp && is_remote {
                advisories.push(X64DBG_REMOTE_ZMQ_WARNING.to_string());
            }

            let probe_ctx = CapabilityProbeContext {
                os: std::env::consts::OS,
                arch: std::env::consts::ARCH,
                store_dir: &store_dir,
                overrides: &ctx.session.settings.engines.tools,
                managed_env: &managed_env,
                process_env: &process_env,
                workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
                only_configured: ctx.session.settings.engines.only_configured,
                runtime_observations: BTreeMap::new(),
            };
            let discovery = discover_native_mcp_backend(backend, &probe_ctx, p.endpoint.as_deref(), is_remote, None);

            let server = if let Some(ep) = discovery.endpoint.as_deref() {
                Server::Url(ServerUrl { url: ep.to_string(), headers: BTreeMap::new() })
            } else if let Some(bin) = discovery.binary_path.as_deref() {
                Server::Command(ServerCommand { command: bin.to_string(), args: Vec::new(), env: BTreeMap::new(), cwd: None })
            } else {
                return Err(ToolError::new(
                    ErrorCode::EngineMissing,
                    format!("Upstream MCP bridge `{}` is neither installed locally nor configured with an endpoint.", backend.engine_id()),
                )
                .with_remediation("Install the MCP bridge (`setup_capabilities_show` / `setup_install_plan`) or pass `endpoint`.")
                .with_details(json!({
                    "service": backend.engine_id(),
                    "discovery": discovery,
                    "security_advisories": advisories,
                })));
            };

            let mut managed =
                ManagedNativeMcpSession::connect(backend, &server, discovery.endpoint.clone(), is_remote, Duration::from_secs(p.timeout.clamp(5, 120)))?;
            if let Some(tgt) = &normalized_target {
                managed.mark_target_matched(tgt.clone(), true);
            }
            let layers = managed.layers.clone();
            let stage = managed.stage();
            let tool_names: Vec<String> = managed.discovered_tools.iter().map(|t| t.name.clone()).collect();

            let rec = RuntimeSessionRegistry::register(
                ctx.session,
                RegisterRuntimeSessionInput {
                    id: p.session_id.clone(),
                    name: None,
                    kind: session_kind_for(backend),
                    target_summary: normalized_target.clone().unwrap_or_else(|| backend.engine_id().to_string()),
                    target_details: json!({
                        "service": backend.engine_id(),
                        "target": normalized_target,
                    }),
                    connection: json!({
                        "endpoint": discovery.endpoint,
                        "remote_mode": is_remote,
                        "host": p.host,
                        "req_rep_port": p.req_rep_port,
                    }),
                    recovery_hints: None,
                    stale_timeout_sec: None,
                    max_event_capacity: None,
                    workflow_id: None,
                    step_id: None,
                    metadata: Some(json!({
                        "managed_by": "native_mcp_session",
                        "service": backend.engine_id(),
                        "endpoint": discovery.endpoint,
                        "remote_mode": is_remote,
                        "host": p.host,
                        "req_rep_port": p.req_rep_port,
                        "target": normalized_target,
                        "layers": layers,
                        "stage": stage,
                        "security_advisories": advisories,
                        "discovered_tools": tool_names,
                    })),
                },
                None,
            )?;

            let _ = RuntimeSessionRegistry::push_events(
                ctx.session,
                &rec.id,
                vec![DynamicEventInput {
                    source: event_source_for(backend),
                    kind: DynamicEventKind::Lifecycle,
                    channel: Some("native_mcp_session".into()),
                    target: normalized_target.clone(),
                    payload: Some(json!({"layers": layers, "remote_mode": is_remote})),
                    raw: Some(format!("Connected to {} (stage={:?})", backend.engine_id(), stage)),
                    metadata: None,
                }],
                None,
            );

            let slot = live_mcp_slot(ctx);
            slot.lock().unwrap_or_else(PoisonError::into_inner).sessions.insert(rec.id.clone(), managed);

            let body = json!({
                "action": "connect",
                "session_id": rec.id,
                "service": backend.engine_id(),
                "layers": layers,
                "stage": stage,
                "discovered_tools": tool_names,
                "remote_mode": is_remote,
                "security_advisories": advisories,
            });
            let ev = EvidenceBuilder::new(
                "native_mcp_session",
                Subject { kind: "native".into(), sha256: None, name: Some(backend.engine_id().into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Connected native MCP session '{}' ({}, stage={:?})", rec.id, backend.engine_id(), stage))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        NativeMcpAction::Disconnect => {
            let sid = p
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`native_mcp_session` action `disconnect` requires `session_id`."))?;

            let slot = live_mcp_slot(ctx);
            let live_report = {
                let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
                guard.sessions.remove(sid).map(|mut s| s.disconnect_friendly())
            };

            let closed = RuntimeSessionRegistry::heartbeat(ctx.session, sid, Some(RuntimeSessionStatus::Closed), None);
            if live_report.is_none() && closed.is_err() {
                return Err(ToolError::new(ErrorCode::NotFound, format!("Native MCP session '{sid}' was not found.")));
            }

            let body = json!({
                "action": "disconnect",
                "session_id": sid,
                "friendly_disconnect": true,
                "host_debugger_preserved": true,
                "target_process_preserved": true,
                "report": live_report,
                "note": "Detached MCP client cleanly without terminating the host debugger or debugged target process.",
            });
            let ev = EvidenceBuilder::new(
                "native_mcp_session",
                Subject { kind: "native".into(), sha256: None, name: Some(("native_mcp_session").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Amicably disconnected native MCP session '{sid}' (host debugger & target preserved)"))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

// ---------------------------------------------------------------------------
// 3. r2_inspect (strict canonical selectors, explicit alias rejection)
// ---------------------------------------------------------------------------

const R2_ALLOWED_FIELDS: &[&str] = &["action", "path", "symbol", "address", "target", "limit", "offset", "timeout", "max_bytes", "mode"];
const R2_REJECTED_ALIAS_KEYS: &[&str] = &["function", "func", "fn", "addr", "sym", "name", "location"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum R2InspectAction {
    Info,
    Sections,
    Imports,
    Exports,
    Strings,
    Functions,
    Xrefs,
    Disasm,
    Decompile,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum R2OutputMode {
    #[default]
    Full,
    Fold,
    Summary,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct R2InspectParams {
    pub action: R2InspectAction,
    /// Absolute path to the binary to inspect.
    pub path: String,
    /// Canonical symbol selector (mutually exclusive with conflicting `address`/`target`).
    #[serde(default)]
    pub symbol: Option<String>,
    /// Canonical address selector (`0x...` hex up to 16 digits or bare decimal).
    #[serde(default)]
    pub address: Option<String>,
    /// Canonical target selector (alias for `symbol` when `symbol` is omitted or identical).
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default = "d_r2_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "d_r2_timeout")]
    pub timeout: u64,
    #[serde(default = "d_r2_max_bytes")]
    pub max_bytes: usize,
    #[serde(default)]
    pub mode: R2OutputMode,
}

fn d_r2_limit() -> usize {
    50
}
fn d_r2_timeout() -> u64 {
    60
}
fn d_r2_max_bytes() -> usize {
    256 * 1024
}

/// Strictly validate raw JSON parameters for `r2_inspect` to reject unknown aliases (e.g. `function`)
/// with a structured `ToolError` before serde deserialization.
pub fn validate_r2_raw_keys(params: &Value) -> Result<(), ToolError> {
    let Some(obj) = params.as_object() else {
        return Err(ToolError::invalid("`r2_inspect` parameters must be a JSON object."));
    };
    let allowed: BTreeSet<&str> = R2_ALLOWED_FIELDS.iter().copied().collect();
    let mut unknown = Vec::new();
    let mut rejected_aliases = Vec::new();
    for key in obj.keys() {
        if !allowed.contains(key.as_str()) {
            unknown.push(key.clone());
            if R2_REJECTED_ALIAS_KEYS.contains(&key.as_str()) {
                rejected_aliases.push(key.clone());
            }
        }
    }
    if !unknown.is_empty() {
        let alias_hint = if !rejected_aliases.is_empty() {
            format!(" Rejected selector alias(es): {}. Use canonical selectors `symbol`, `address`, or `target` instead.", rejected_aliases.join(", "))
        } else {
            String::new()
        };
        return Err(ToolError::invalid(format!("`r2_inspect` rejected unknown parameter(s): {}.{}", unknown.join(", "), alias_hint))
            .with_remediation("Supply only canonical selector parameters: `symbol`, `address`, or `target`.")
            .with_details(json!({
                "reason": "unknown_parameter_alias",
                "unknown_fields": unknown,
                "rejected_aliases": rejected_aliases,
                "allowed_selectors": ["symbol", "address", "target"],
            })));
    }
    Ok(())
}

/// Resolved canonical selector for `r2_inspect`, faithfully distinguishing explicit vs defaulted `entry0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedR2Selector {
    pub reference: Option<String>,
    pub target: Option<String>,
    pub reference_defaulted: bool,
}

pub fn resolve_r2_selector(p: &R2InspectParams) -> Result<ResolvedR2Selector, ToolError> {
    let sym = p.symbol.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let tgt = p.target.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let addr = p.address.as_deref().map(str::trim).filter(|s| !s.is_empty());

    // Reject conflicting selectors.
    if let (Some(s), Some(t)) = (sym, tgt)
        && s != t
    {
        return Err(ToolError::invalid(format!("Conflicting selectors: `symbol` ('{s}') != `target` ('{t}').")));
    }
    let named = sym.or(tgt);
    if named.is_some() && addr.is_some() {
        return Err(ToolError::invalid("Conflicting selectors: supply either `address` OR `symbol`/`target`, not both."));
    }

    // Validate address syntax strictly (reject r2 arithmetic expressions / shell metacharacters).
    let canonical_addr = if let Some(a) = addr {
        if a.contains([';', '|', '`', '$', '\n', '\r', '+', '-', '*', ' ']) {
            return Err(ToolError::invalid(format!(
                "Invalid `address` selector '{a}': expressions and shell metacharacters are forbidden; supply a plain hex (`0x...`) or decimal address."
            )));
        }
        let parsed = parse_u64_address(&Value::String(a.to_string()), "address")?;
        Some(format!("0x{parsed:x}"))
    } else {
        None
    };

    if let Some(n) = named
        && n.contains([';', '|', '`', '$', '\n', '\r', ' '])
    {
        return Err(ToolError::invalid(format!("Invalid symbol/target selector '{n}': whitespace and command separators are forbidden.")));
    }

    match p.action {
        R2InspectAction::Xrefs => {
            let reference = canonical_addr
                .or_else(|| named.map(str::to_string))
                .ok_or_else(|| ToolError::invalid("`r2_inspect` action `xrefs` requires a canonical selector (`symbol`, `address`, or `target`)."))?;
            Ok(ResolvedR2Selector { reference: Some(reference.clone()), target: named.map(str::to_string).or(Some(reference)), reference_defaulted: false })
        }
        R2InspectAction::Disasm | R2InspectAction::Decompile => {
            if let Some(reference) = canonical_addr.or_else(|| named.map(str::to_string)) {
                Ok(ResolvedR2Selector { reference: Some(reference.clone()), target: named.map(str::to_string).or(Some(reference)), reference_defaulted: false })
            } else {
                Ok(ResolvedR2Selector { reference: Some("entry0".to_string()), target: Some("entry0".to_string()), reference_defaulted: true })
            }
        }
        _ => {
            let reference = canonical_addr.or_else(|| named.map(str::to_string));
            Ok(ResolvedR2Selector { reference: reference.clone(), target: named.map(str::to_string).or(reference), reference_defaulted: false })
        }
    }
}

fn r2_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    validate_r2_raw_keys(&params)?;
    let p: R2InspectParams = parse_params(params)?;
    let selector = resolve_r2_selector(&p)?;

    if p.action == R2InspectAction::Disasm && p.offset.saturating_add(p.limit) > 2_000 {
        return Err(ToolError::invalid("`r2_inspect` disasm requires `offset + limit <= 2000`."));
    }
    let path = Path::new(p.path.trim());
    if !path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Target binary '{}' does not exist.", path.display())));
    }

    // Locate radare2 (or rizin fallback if radare2 is absent).
    let r2_bin = ctx.session.settings.engine_path("radare2").or_else(|| ctx.session.settings.engine_path("rizin"));
    let Some(bin_path) = r2_bin else {
        return Err(ToolError::new(ErrorCode::EngineMissing, "radare2 (`r2`) is not installed or configured on this host.")
            .with_remediation("Install radare2 (`setup_capabilities_show` / `setup_install_plan`) or configure Settings -> Engines.")
            .with_details(json!({
                "status": "missing_dependency",
                "dependency": "radare2",
                "reference": selector.reference,
                "target": selector.target,
                "reference_defaulted": selector.reference_defaulted,
            })));
    };

    let cmd = match p.action {
        R2InspectAction::Info => "iIj".to_string(),
        R2InspectAction::Sections => "iSj".to_string(),
        R2InspectAction::Imports => "iij".to_string(),
        R2InspectAction::Exports => "iEj".to_string(),
        R2InspectAction::Strings => "izj".to_string(),
        R2InspectAction::Functions => "aa;aflj".to_string(),
        R2InspectAction::Xrefs => format!("aa;axtj @ {}", selector.reference.as_deref().unwrap_or("entry0")),
        R2InspectAction::Disasm => format!("aa;pdj {} @ {}", p.limit.clamp(1, 2000), selector.reference.as_deref().unwrap_or("entry0")),
        R2InspectAction::Decompile => format!("aa;pdc @ {}", selector.reference.as_deref().unwrap_or("entry0")),
    };

    let max_bytes = p.max_bytes.clamp(4096, 4 * 1024 * 1024);
    let out = Process::new(&bin_path)
        .args(["-N", "-q", "-c", &cmd, &path.display().to_string()])
        .timeout(Duration::from_secs(p.timeout.clamp(5, 300)))
        .stdout_cap(max_bytes)
        .stderr_cap(256 * 1024)
        .cancel({
            let c = ctx.cancel.clone();
            std::sync::Arc::new(move || c.is_cancelled())
        })
        .label("r2_inspect")
        .run()?;
    if !out.success {
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("radare2 exited {:?}: {}", out.code, out.end_text().trim())).with_details(json!({
            "reference": selector.reference,
            "target": selector.target,
            "reference_defaulted": selector.reference_defaulted,
        })));
    }

    let raw_out = out.stdout_text();
    let parsed_payload = serde_json::from_str::<Value>(raw_out.trim()).unwrap_or_else(|_| Value::String(raw_out.clone()));
    let body = json!({
        "status": "ok",
        "action": p.action,
        "path": path.display().to_string(),
        "command": cmd,
        "details": {
            "reference": selector.reference,
            "target": selector.target,
            "reference_defaulted": selector.reference_defaulted,
            "mode": p.mode,
            "limit": p.limit,
            "offset": p.offset,
            "stdout_truncated": out.stdout_truncated,
        },
        "payload": parsed_payload,
    });
    let ev = EvidenceBuilder::new(
        "r2_inspect",
        Subject { kind: "native".into(), sha256: Some(sha256_hex(raw_out.as_bytes())), name: Some(path.display().to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary(format!("r2_inspect `{:?}` on {} (reference={:?}, defaulted={})", p.action, path.display(), selector.reference, selector.reference_defaulted))
    .result(body)
    .authority(Authority::OutsideService)
    .confidence(Confidence::Observed)
    .coverage(if out.stdout_truncated {
        Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None }
    } else {
        Coverage::complete(1)
    })
    .build()?;
    Ok(ToolOutput::evidence(ev))
}
