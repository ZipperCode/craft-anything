//! Multi-backend deobfuscation tool (`deobfuscate`):
//! `jadx` | `d810-ng` | `simplify` | `msynth` | `blackdex`.
//!
//! Disciplines:
//! - Deep-mode only (excluded from `clean_room.rs`) with honest side-effect declarations.
//! - Original input files remain strictly read-only (`ensure_distinct_output_path` rejects in-place overwrites).
//! - Independent artifact publication under `.cany/artifacts/deobfuscate/` (or explicit `out`).
//! - Honest per-backend dependency checks and scope boundaries (e.g., Simplify primary `classes.dex`
//!   multidex limit; d810-ng explicit function target without silent fallback; msynth safe AST + Z3 SMT
//!   separating simplification success from formal equivalence; BlackDex explicit device + package).

use super::dex_tools::ensure_distinct_output_path;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::CapabilityProbeContext;
use craft_anything_engines::native_workers::{
    DEFAULT_ARTIFACT_SPILL_BYTES, DEFAULT_NATIVE_WORKER_STDOUT_CAP, DEOBFUSCATE_D810_WORKER_PY, DEOBFUSCATE_MSYNTH_WORKER_PY, NativePythonWorkerRequest,
    NativeWorkerOutcome, materialize_native_worker_bundle, probe_native_tool_status, run_native_python_worker, spill_large_text_artifact,
};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::process::Process;
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "deobfuscate_run",
        title: "Multi-backend deobfuscation (jadx / d810-ng / simplify / msynth / blackdex)",
        summary: "Inspect backend readiness (`status`) or run deobfuscation (`analyze`) across `jadx`, `d810-ng`, `simplify`, `msynth`, and `blackdex`. Preserves original inputs strictly read-only, writes independent artifacts, enforces backend-specific parameter bounds, and reports structured missing-dependency setup guidance.",
        beginner: "Check or run a deobfuscation backend (JADX, d810-ng, Simplify, msynth, or BlackDex) into an independent output.",
        toolset: Toolset::Native,
        effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
        requires: Requires::Nothing,
        input_schema: schema_of::<DeobfuscateParams>,
        run: deobfuscate,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeobfuscateAction {
    Status,
    Analyze,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DeobfuscateBackend {
    Jadx,
    #[serde(rename = "d810-ng")]
    D810Ng,
    Simplify,
    Msynth,
    Blackdex,
}

impl DeobfuscateBackend {
    pub const ALL: [DeobfuscateBackend; 5] =
        [DeobfuscateBackend::Jadx, DeobfuscateBackend::D810Ng, DeobfuscateBackend::Simplify, DeobfuscateBackend::Msynth, DeobfuscateBackend::Blackdex];

    pub const fn engine_id(self) -> &'static str {
        match self {
            DeobfuscateBackend::Jadx => "jadx",
            DeobfuscateBackend::D810Ng => "d810-ng",
            DeobfuscateBackend::Simplify => "simplify",
            DeobfuscateBackend::Msynth => "msynth",
            DeobfuscateBackend::Blackdex => "blackdex",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlackdexAction {
    #[default]
    Auto,
    Install,
    Launch,
    Collect,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MsynthMode {
    #[default]
    Ast,
    Synthesis,
}

impl MsynthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            MsynthMode::Ast => "ast",
            MsynthMode::Synthesis => "synthesis",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeobfuscateParams {
    pub action: DeobfuscateAction,
    /// Deobfuscation backend (`jadx`, `d810-ng`, `simplify`, `msynth`, `blackdex`). Required for `analyze`.
    #[serde(default)]
    pub backend: Option<DeobfuscateBackend>,
    /// Input file path (required for `jadx`, `d810-ng`, `simplify`; kept strictly read-only).
    #[serde(default)]
    pub path: Option<String>,
    /// Independent output file/directory path (never overwrites `path`).
    #[serde(default)]
    pub out: Option<String>,
    /// Timeout in seconds (clamped per backend; default 120).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    // -- d810-ng --
    /// Target function name or hex address (REQUIRED for `d810-ng`; no fallback to another function).
    #[serde(default)]
    pub function: Option<Value>,
    /// Unflattener profile (`ollvm`, `tigress`, `approov`, `hodur`, `generic`, `none`; default `ollvm`).
    #[serde(default)]
    pub unflattener: Option<String>,
    /// Optional custom d810-ng JSON project configuration file path.
    #[serde(default)]
    pub config_json: Option<String>,
    // -- msynth --
    /// Mixed Boolean-Arithmetic (MBA) expression to simplify (REQUIRED for `msynth`).
    #[serde(default)]
    pub expression: Option<String>,
    /// Bit-width for `msynth` (strictly 8, 16, 32, or 64; default 32).
    #[serde(default = "d_bit_width")]
    pub bit_width: u32,
    /// Simplification mode for `msynth` (`ast` or `synthesis`, default `ast`).
    #[serde(default)]
    pub mode: MsynthMode,
    /// Run Z3 SMT formal equivalence verification on the simplified MBA expression (default true).
    #[serde(default = "d_true")]
    pub verify_smt: bool,
    // -- simplify --
    #[serde(default)]
    pub include_types: Vec<String>,
    #[serde(default)]
    pub exclude_types: Vec<String>,
    #[serde(default = "d_max_addr_visits")]
    pub max_address_visits: usize,
    #[serde(default = "d_max_method_visits")]
    pub max_method_visits: usize,
    #[serde(default = "d_max_call_depth")]
    pub max_call_depth: usize,
    // -- jadx --
    #[serde(default)]
    pub class_filter: Option<String>,
    #[serde(default)]
    pub decryptor_class: Option<String>,
    // -- blackdex --
    #[serde(default)]
    pub blackdex_action: BlackdexAction,
    /// Explicit Android ADB device serial (required for `blackdex` live operations).
    #[serde(default)]
    pub device: Option<String>,
    /// Target Android package name (required for `blackdex` unless `apk_path` is provided).
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub apk_path: Option<String>,
}

fn d_timeout() -> u64 {
    120
}
fn d_bit_width() -> u32 {
    32
}
fn d_true() -> bool {
    true
}
fn d_max_addr_visits() -> usize {
    10_000
}
fn d_max_method_visits() -> usize {
    1_000
}
fn d_max_call_depth() -> usize {
    50
}

fn artifact_root_for(ctx: &Ctx<'_>, subdir: &str) -> PathBuf {
    if let Some(proj) = &ctx.session.project { proj.root.join("artifacts").join(subdir) } else { ctx.session.config_dir().join("artifacts").join(subdir) }
}

fn deobfuscate(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DeobfuscateParams = parse_params(params)?;
    let host_os = std::env::consts::OS;
    let host_arch = std::env::consts::ARCH;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
    let overrides = ctx.session.settings.engines.tools.clone();
    let workspace_dir = ctx.session.project.as_ref().map(|pr| pr.root.clone());
    let probe_ctx = CapabilityProbeContext {
        os: host_os,
        arch: host_arch,
        store_dir: &store_dir,
        overrides: &overrides,
        managed_env: &managed_env,
        process_env: &process_env,
        workspace_dir: workspace_dir.as_deref(),
        only_configured: ctx.session.settings.engines.only_configured,
        runtime_observations: BTreeMap::new(),
    };

    match p.action {
        DeobfuscateAction::Status => {
            let targets: Vec<DeobfuscateBackend> = match p.backend {
                Some(b) => vec![b],
                None => DeobfuscateBackend::ALL.to_vec(),
            };
            let mut entries = Vec::with_capacity(targets.len());
            for b in targets {
                let st = probe_native_tool_status(b.engine_id(), &probe_ctx)?;
                entries.push(json!({
                    "backend": b.engine_id(),
                    "installed": st.available,
                    "compatible": st.platform_supported,
                    "can_start": st.available,
                    "path": st.binary_path,
                    "reason": st.reason,
                    "notes": st.notes,
                    "setup_hint": "Check `setup_capabilities_show` and `setup_install_plan`.",
                }));
            }
            let body = json!({
                "action": "status",
                "platform": format!("{host_os}/{host_arch}"),
                "backends": entries,
            });
            let ev = EvidenceBuilder::new(
                "deobfuscate",
                Subject { kind: "native".into(), sha256: None, name: Some(("deobfuscate").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("Deobfuscation backend readiness inspected")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        DeobfuscateAction::Analyze => {
            let backend = p.backend.ok_or_else(|| {
                ToolError::invalid("`deobfuscate` action `analyze` requires `backend` (`jadx`, `d810-ng`, `simplify`, `msynth`, or `blackdex`).")
            })?;

            // Guard read-only input invariant whenever both `path` and `out` are supplied.
            if let (Some(in_s), Some(out_s)) =
                (p.path.as_deref().map(str::trim).filter(|s| !s.is_empty()), p.out.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            {
                ensure_distinct_output_path(Path::new(in_s), Path::new(out_s))?;
            }

            match backend {
                DeobfuscateBackend::Msynth => run_msynth(ctx, &p, &store_dir, &managed_env),
                DeobfuscateBackend::D810Ng => run_d810(ctx, &p, &store_dir, &probe_ctx),
                DeobfuscateBackend::Simplify => run_simplify(ctx, &p, &probe_ctx),
                DeobfuscateBackend::Jadx => run_jadx(ctx, &p, &probe_ctx),
                DeobfuscateBackend::Blackdex => run_blackdex(ctx, &p, &probe_ctx),
            }
        }
    }
}

fn run_msynth(
    ctx: &mut Ctx<'_>,
    p: &DeobfuscateParams,
    store_dir: &Path,
    managed_env: &craft_anything_platform::runtime_env::ManagedEnv,
) -> Result<ToolOutput, ToolError> {
    let expr = p
        .expression
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::invalid("`deobfuscate` backend `msynth` requires non-empty `expression`."))?;
    if !matches!(p.bit_width, 8 | 16 | 32 | 64) {
        return Err(ToolError::invalid(format!("`msynth` `bit_width` must be one of 8, 16, 32, or 64 (got {})", p.bit_width)));
    }
    let payload = json!({
        "expression": expr,
        "bit_width": p.bit_width,
        "mode": p.mode.as_str(),
        "verify_smt": p.verify_smt,
    });
    let extra_env = BTreeMap::new();
    let outcome = run_native_python_worker(&NativePythonWorkerRequest {
        store_dir,
        managed_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        explicit_python: None,
        only_configured_python: ctx.session.settings.engines.only_configured,
        bundle_name: "deobfuscate-msynth",
        entry_file: "deobfuscate-msynth-worker.py",
        files: &[("deobfuscate-msynth-worker.py", DEOBFUSCATE_MSYNTH_WORKER_PY)],
        args: &[],
        stdin_payload: Some(&payload),
        extra_env: &extra_env,
        cwd: None,
        timeout: Duration::from_secs(p.timeout.clamp(5, 300)),
        stdout_cap: DEFAULT_NATIVE_WORKER_STDOUT_CAP,
        cancel: Some({
            let c = ctx.cancel.clone();
            std::sync::Arc::new(move || c.is_cancelled())
        }),
    })?;

    match outcome {
        NativeWorkerOutcome::MissingDependency(info) => {
            let details = info.to_json();
            Err(ToolError::new(ErrorCode::EngineMissing, info.message).with_remediation(info.setup_hint).with_details(details))
        }
        NativeWorkerOutcome::Failed { message, stderr, exit_code } => {
            Err(ToolError::new(ErrorCode::ProgramFailed, message).with_details(json!({"stderr": stderr, "exit_code": exit_code})))
        }
        NativeWorkerOutcome::Ok { response, duration_ms, .. } => {
            if response.get("status").and_then(Value::as_str) == Some("error") {
                let msg = response.get("error").and_then(Value::as_str).unwrap_or("msynth worker failed");
                return Err(ToolError::new(ErrorCode::ProgramFailed, msg).with_details(response));
            }
            let art_dir = artifact_root_for(ctx, "deobfuscate");
            let report_text = serde_json::to_string_pretty(&response).unwrap_or_default();
            let summary = spill_large_text_artifact(
                &art_dir,
                &format!("msynth_{}.json", &sha256_hex(expr.as_bytes())[..12]),
                &report_text,
                DEFAULT_ARTIFACT_SPILL_BYTES,
            )?;
            let body = json!({
                "action": "analyze",
                "backend": "msynth",
                "success": true,
                "duration_ms": duration_ms,
                "result": response,
                "artifact_summary": summary,
            });
            let ev = EvidenceBuilder::new(
                "deobfuscate",
                Subject { kind: "native".into(), sha256: None, name: Some(("msynth").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("msynth MBA analysis completed")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Derived)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

fn run_d810(ctx: &mut Ctx<'_>, p: &DeobfuscateParams, store_dir: &Path, probe_ctx: &CapabilityProbeContext<'_>) -> Result<ToolOutput, ToolError> {
    let input_path_str = p
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::invalid("`deobfuscate` backend `d810-ng` requires non-empty `path` (binary or .i64/.idb)."))?;
    let func_val = p.function.as_ref().ok_or_else(|| {
        ToolError::invalid(
            "`deobfuscate` backend `d810-ng` requires explicit `function` (symbol name or address); silent fallback to another function is forbidden.",
        )
    })?;
    if matches!(func_val, Value::Null) || func_val.as_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(ToolError::invalid("`d810-ng` `function` parameter must be non-empty."));
    }
    let input_path = Path::new(input_path_str);
    if !input_path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Input file '{}' does not exist.", input_path.display())));
    }

    let unflattener = p.unflattener.as_deref().unwrap_or("ollvm").trim().to_ascii_lowercase();
    if !matches!(unflattener.as_str(), "ollvm" | "tigress" | "approov" | "hodur" | "generic" | "none") {
        return Err(ToolError::invalid(format!("Unsupported d810-ng `unflattener` '{unflattener}'; allowed: ollvm, tigress, approov, hodur, generic, none.")));
    }

    let ida_status = probe_native_tool_status("ida", probe_ctx)?;
    let d810_status = probe_native_tool_status("d810-ng", probe_ctx)?;
    if !ida_status.available || !d810_status.available {
        return Err(ToolError::new(ErrorCode::EngineMissing, "d810-ng requires IDA Pro 9+ (with Hex-Rays) and d810-ng installed.")
            .with_remediation("Install IDA Pro 9+ and d810-ng, then verify via `setup_capabilities_show`.")
            .with_details(json!({
                "backend": "d810-ng",
                "ida_available": ida_status.available,
                "d810_available": d810_status.available,
            })));
    }

    let stage_dir = materialize_native_worker_bundle(store_dir, "deobfuscate-d810", &[("deobfuscate-d810-worker.py", DEOBFUSCATE_D810_WORKER_PY)])?;
    let worker_py = stage_dir.join("deobfuscate-d810-worker.py");
    let out_dir = p.out.as_deref().map(PathBuf::from).unwrap_or_else(|| artifact_root_for(ctx, "deobfuscate"));
    std::fs::create_dir_all(&out_dir).map_err(|e| ToolError::io(out_dir.display(), e))?;
    let report_path = out_dir.join("d810_report.json");
    let cfg_path = out_dir.join("d810_config.json");
    let cfg_json = json!({
        "function": func_val,
        "unflattener": unflattener,
        "config_json": p.config_json,
        "output_path": report_path.display().to_string(),
    });
    craft_anything_platform::fs::write_atomic(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap_or_default().as_slice())?;

    let ida_bin = ida_status.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "IDA executable path missing"))?;
    let out = Process::new(&ida_bin)
        .args(["-A", &format!("-S{} {}", worker_py.display(), cfg_path.display()), input_path_str])
        .timeout(Duration::from_secs(p.timeout.clamp(5, 600)))
        .stdout_cap(1024 * 1024)
        .stderr_cap(1024 * 1024)
        .cancel({
            let c = ctx.cancel.clone();
            std::sync::Arc::new(move || c.is_cancelled())
        })
        .label("d810-ng")
        .run()?;
    let report_text = std::fs::read_to_string(&report_path)
        .map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("d810-ng did not write report JSON (exit {:?}): {e}", out.code)))?;
    let report: Value =
        serde_json::from_str(&report_text).map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("Invalid d810-ng report JSON: {e}")))?;
    if report.get("status").and_then(Value::as_str) != Some("ok") {
        let msg = report.get("error").and_then(Value::as_str).unwrap_or("d810-ng deobfuscation failed");
        return Err(ToolError::new(ErrorCode::ProgramFailed, msg).with_details(report));
    }

    let body = json!({
        "action": "analyze",
        "backend": "d810-ng",
        "success": true,
        "input_path": input_path_str,
        "report_path": report_path.display().to_string(),
        "report": report,
        "limitation": "Hex-Rays microcode simplification reduces pseudocode complexity but does not independently constitute formal semantic verification.",
    });
    let ev = EvidenceBuilder::new(
        "deobfuscate",
        Subject { kind: "native".into(), sha256: Some(sha256_hex(report_text.as_bytes())), name: Some(input_path.display().to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary("d810-ng microcode deobfuscation completed")
    .result(body)
    .authority(Authority::OutsideService)
    .confidence(Confidence::Derived)
    .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
    .limitation(Limitation::new("semantic", "Pseudocode line reduction is not formal semantic equivalence."))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn run_simplify(ctx: &mut Ctx<'_>, p: &DeobfuscateParams, probe_ctx: &CapabilityProbeContext<'_>) -> Result<ToolOutput, ToolError> {
    let input_path_str = p
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::invalid("`deobfuscate` backend `simplify` requires non-empty `path` (.dex or .apk)."))?;
    let input_path = Path::new(input_path_str);
    if !input_path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Input file '{}' does not exist.", input_path.display())));
    }
    if p.max_address_visits == 0 || p.max_method_visits == 0 || p.max_call_depth == 0 {
        return Err(ToolError::invalid("`max_address_visits`, `max_method_visits`, and `max_call_depth` must all be >= 1."));
    }
    let st = probe_native_tool_status("simplify", probe_ctx)?;
    if !st.available {
        return Err(ToolError::new(ErrorCode::EngineMissing, "Simplify (Java Dalvik virtual execution deobfuscator) is not installed.")
            .with_remediation("Install Java + Simplify and check `setup_capabilities_show`.")
            .with_details(json!({"backend": "simplify", "reason": st.reason})));
    }
    let out_path = p.out.as_deref().map(PathBuf::from).unwrap_or_else(|| artifact_root_for(ctx, "deobfuscate").join("simplify_out.dex"));
    ensure_distinct_output_path(input_path, &out_path)?;
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
    }
    let bin = st.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "Simplify binary path missing"))?;
    let mut args = vec![
        "-o".to_string(),
        out_path.display().to_string(),
        "--max-address-visits".to_string(),
        p.max_address_visits.to_string(),
        "--max-method-visits".to_string(),
        p.max_method_visits.to_string(),
        "--max-call-depth".to_string(),
        p.max_call_depth.to_string(),
    ];
    for inc in &p.include_types {
        args.push("-it".to_string());
        args.push(inc.clone());
    }
    for exc in &p.exclude_types {
        args.push("-et".to_string());
        args.push(exc.clone());
    }
    args.push(input_path_str.to_string());
    let out = Process::new(&bin)
        .args(&args)
        .timeout(Duration::from_secs(p.timeout.clamp(5, 600)))
        .stdout_cap(1024 * 1024)
        .stderr_cap(1024 * 1024)
        .cancel({
            let c = ctx.cancel.clone();
            std::sync::Arc::new(move || c.is_cancelled())
        })
        .label("simplify")
        .run()?;
    if !out.success {
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Simplify failed (exit {:?}): {}", out.code, out.end_text().trim())));
    }
    let dex_bytes = std::fs::read(&out_path).map_err(|e| ToolError::io(out_path.display(), e))?;
    if dex_bytes.len() < 0x70 || &dex_bytes[0..4] != b"dex\n" {
        return Err(ToolError::new(ErrorCode::ProgramFailed, "Simplify output is not a valid DEX file."));
    }
    let digest = sha256_hex(&dex_bytes);
    let body = json!({
        "action": "analyze",
        "backend": "simplify",
        "success": true,
        "input_path": input_path_str,
        "out_dex": out_path.display().to_string(),
        "out_bytes": dex_bytes.len(),
        "out_sha256": digest,
        "multidex_note": "Simplify operates on a single DEX item (primary classes.dex for APK inputs).",
    });
    let ev = EvidenceBuilder::new(
        "deobfuscate",
        Subject { kind: "native".into(), sha256: Some(digest), name: Some(out_path.display().to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary("Simplify DEX deobfuscation completed")
    .result(body)
    .authority(Authority::OutsideService)
    .confidence(Confidence::Derived)
    .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn run_jadx(ctx: &mut Ctx<'_>, p: &DeobfuscateParams, probe_ctx: &CapabilityProbeContext<'_>) -> Result<ToolOutput, ToolError> {
    let input_path_str = p
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::invalid("`deobfuscate` backend `jadx` requires non-empty `path`."))?;
    let input_path = Path::new(input_path_str);
    if !input_path.is_file() {
        return Err(ToolError::new(ErrorCode::NotFound, format!("Input file '{}' does not exist.", input_path.display())));
    }
    let st = probe_native_tool_status("jadx", probe_ctx)?;
    if !st.available {
        return Err(ToolError::new(ErrorCode::EngineMissing, "JADX CLI is not installed.")
            .with_remediation("Install JADX and check `setup_capabilities_show`.")
            .with_details(json!({"backend": "jadx", "reason": st.reason})));
    }
    let out_dir = p.out.as_deref().map(PathBuf::from).unwrap_or_else(|| artifact_root_for(ctx, "deobfuscate").join("jadx_out"));
    ensure_distinct_output_path(input_path, &out_dir)?;
    std::fs::create_dir_all(&out_dir).map_err(|e| ToolError::io(out_dir.display(), e))?;
    let bin = st.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "JADX binary path missing"))?;
    let out = Process::new(&bin)
        .args(["--deobf", "-d", &out_dir.display().to_string(), input_path_str])
        .timeout(Duration::from_secs(p.timeout.clamp(5, 600)))
        .stdout_cap(2 * 1024 * 1024)
        .stderr_cap(1024 * 1024)
        .cancel({
            let c = ctx.cancel.clone();
            std::sync::Arc::new(move || c.is_cancelled())
        })
        .label("jadx-deobf")
        .run()?;
    if !out.success {
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("JADX deobfuscation failed (exit {:?}): {}", out.code, out.end_text().trim())));
    }
    let body = json!({
        "action": "analyze",
        "backend": "jadx",
        "success": true,
        "input_path": input_path_str,
        "out_dir": out_dir.display().to_string(),
        "exit_code": out.code,
    });
    let ev = EvidenceBuilder::new(
        "deobfuscate",
        Subject { kind: "native".into(), sha256: Some(sha256_hex(input_path_str.as_bytes())), name: Some(input_path.display().to_string()) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary("JADX deobfuscation completed")
    .result(body)
    .authority(Authority::OutsideService)
    .confidence(Confidence::Derived)
    .coverage(Coverage::complete(1))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn run_blackdex(_ctx: &mut Ctx<'_>, p: &DeobfuscateParams, probe_ctx: &CapabilityProbeContext<'_>) -> Result<ToolOutput, ToolError> {
    let device =
        p.device.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
            ToolError::invalid("`deobfuscate` backend `blackdex` requires an explicit `device` serial (implicit device guessing is forbidden).")
        })?;
    let pkg = p.package_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let apk = p.apk_path.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if pkg.is_none() && apk.is_none() {
        return Err(ToolError::invalid("`deobfuscate` backend `blackdex` requires `package_name` or `apk_path`."));
    }
    let adb_st = probe_native_tool_status("adb", probe_ctx)?;
    let bd_st = probe_native_tool_status("blackdex", probe_ctx)?;
    if !adb_st.available || !bd_st.available {
        return Err(ToolError::new(ErrorCode::EngineMissing, format!("BlackDex on-device unpacking requires ADB and BlackDex APKs (device='{device}')."))
            .with_remediation("Install ADB and provision BlackDex APKs via `setup_capabilities_show` / `setup_install_plan`.")
            .with_details(json!({
                "backend": "blackdex",
                "device": device,
                "package_name": pkg,
                "blackdex_action": p.blackdex_action,
                "adb_available": adb_st.available,
                "blackdex_available": bd_st.available,
            })));
    }
    Err(ToolError::new(
        ErrorCode::EngineMissing,
        format!("BlackDex requires live connected Android device '{device}' (API >= 21) and interactive target selection."),
    ))
}
