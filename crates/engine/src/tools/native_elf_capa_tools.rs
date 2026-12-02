//! Deep ELF inspection (`elf_lief_inspect`), Android `.so` memory dump & SoFixer structural repair
//! (`so_dump_repair`), and Mandiant capa behavioral capability inspection (`capability_capa_inspect`).
//!
//! All three tools are Deep-mode only (excluded from `clean_room.rs`) and declare honest `Effects`.

use super::dex_tools::ensure_distinct_output_path;
use super::vmp_tools::parse_u64_address;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::CapabilityProbeContext;
use craft_anything_engines::native_workers::{
    CAPABILITY_INSPECT_WORKER_PY, DEFAULT_ARTIFACT_SPILL_BYTES, DEFAULT_NATIVE_WORKER_STDOUT_CAP, ELF_INSPECT_WORKER_PY, NativePythonWorkerRequest,
    NativeWorkerOutcome, probe_native_tool_status, run_native_python_worker, spill_large_text_artifact,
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

const MAX_CAPA_SAMPLE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CAPA_REPORT_BYTES: u64 = 12 * 1024 * 1024;
const DEFAULT_ELF_QUERY_SPILL_BYTES: usize = 4_096;

pub const CAPA_CANDIDATE_LIMITATION: &str = "capa rules match static structural/feature patterns and produce `static_candidate` behavioral evidence only; matches are NOT proof of live runtime execution.";
pub const SOFIXER_REPAIR_LIMITATION: &str = "SoFixer structural reconstruction restores ELF section headers and dynamic tables for static analysis (`is_analyzable`); it NEVER certifies the repaired binary as runnable (`is_runnable: false`).";

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "elf_lief_inspect",
            title: "Deep ELF inspection via LIEF (constructors, dynamic, relocations, address map)",
            summary: "Inspect ELF headers, segments, dynamic entries, constructors/destructors, relocations, sections, symbols, and VA-to-file-offset mappings via the embedded LIEF Python worker (`status` / `query`). Spills large JSON responses to `.cany/artifacts/elf/` and returns compact summaries.",
            beginner: "Query deep ELF structures (constructors, dynamic tables, relocations, VA mappings) using LIEF.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::WRITES_FILESYSTEM,
            requires: Requires::Nothing,
            input_schema: schema_of::<ElfLiefInspectParams>,
            run: elf_lief_inspect,
        },
        ToolSpec {
            id: "so_dump_repair",
            title: "ELF / Android .so memory dump & SoFixer structural repair",
            summary: "Check SoFixer availability or repair dumped `.so` memory images (`status` / `dump` / `repair` / `dump_and_repair`). Preserves the original sample, raw memory dump, mapping manifest, and repaired ELF as four separate artifacts (never overwrites inputs) and separates `candidate_valid`, `is_analyzable`, and `is_runnable: false`.",
            beginner: "Check SoFixer or rebuild section headers on a dumped `.so` memory image into a new file.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            requires: Requires::Nothing,
            input_schema: schema_of::<SoDumpRepairParams>,
            run: so_dump_repair,
        },
        ToolSpec {
            id: "capability_capa_inspect",
            title: "Behavioral capability identification via Mandiant capa",
            summary: "Check capa availability, run capa detection on a binary, or normalize an existing capa v9/v10 JSON report offline (`status` / `detect` / `import`) via the embedded lossless JSON worker. Strictly enforces `static_candidate` evidence attribution (never runtime proof) and spills large reports to `.cany/artifacts/capa/`.",
            beginner: "Identify behavioral capabilities (ATT&CK / MBC) with capa or normalize a capa JSON report.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS,
            requires: Requires::Nothing,
            input_schema: schema_of::<CapabilityCapaInspectParams>,
            run: capability_capa_inspect,
        },
    ]
}

fn artifact_root_for(ctx: &Ctx<'_>, subdir: &str) -> PathBuf {
    if let Some(proj) = &ctx.session.project { proj.root.join("artifacts").join(subdir) } else { ctx.session.config_dir().join("artifacts").join(subdir) }
}

fn validate_regular_non_symlink(path: &Path, label: &str, max_bytes: u64) -> Result<u64, ToolError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(ToolError::invalid(format!("Refusing symlink for {label}: '{}'", path.display())));
    }
    if !meta.is_file() {
        return Err(ToolError::invalid(format!("{label} '{}' is not a regular file.", path.display())));
    }
    if meta.len() > max_bytes {
        return Err(ToolError::invalid(format!("{label} '{}' size ({} bytes) exceeds limit ({max_bytes} bytes).", path.display(), meta.len())));
    }
    Ok(meta.len())
}

// ---------------------------------------------------------------------------
// 1. elf_lief_inspect
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ElfLiefAction {
    Status,
    Query,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ElfQueryType {
    #[default]
    Info,
    Segments,
    Dynamic,
    Constructors,
    Relocations,
    Sections,
    Symbols,
    AddressMap,
    All,
}

impl ElfQueryType {
    pub const fn as_str(self) -> &'static str {
        match self {
            ElfQueryType::Info => "info",
            ElfQueryType::Segments => "segments",
            ElfQueryType::Dynamic => "dynamic",
            ElfQueryType::Constructors => "constructors",
            ElfQueryType::Relocations => "relocations",
            ElfQueryType::Sections => "sections",
            ElfQueryType::Symbols => "symbols",
            ElfQueryType::AddressMap => "address_map",
            ElfQueryType::All => "all",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ElfLiefInspectParams {
    pub action: ElfLiefAction,
    /// Path to target ELF binary (required for `query`).
    #[serde(default)]
    pub path: Option<String>,
    /// Query category (`info`, `segments`, `dynamic`, `constructors`, `relocations`, `sections`, `symbols`, `address_map`, `all`).
    #[serde(default)]
    pub query_type: ElfQueryType,
    /// Optional Virtual Address for `address_map` query (passed directly to LIEF, never rebased).
    #[serde(default)]
    pub address: Option<Value>,
    /// Optional physical file offset for `address_map` query.
    #[serde(default)]
    pub file_offset: Option<Value>,
    /// Optional substring filter.
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default = "d_elf_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "d_elf_timeout")]
    pub timeout: u64,
}

fn d_elf_limit() -> usize {
    100
}
fn d_elf_timeout() -> u64 {
    60
}

fn elf_lief_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ElfLiefInspectParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let extra_env = BTreeMap::new();
    let explicit_py = std::env::var_os("LIEF_PYTHON").map(PathBuf::from);

    match p.action {
        ElfLiefAction::Status => {
            let payload = json!({"action": "probe"});
            let outcome = run_native_python_worker(&NativePythonWorkerRequest {
                store_dir: &store_dir,
                managed_env: &managed_env,
                workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
                explicit_python: explicit_py.as_deref(),
                only_configured_python: ctx.session.settings.engines.only_configured,
                bundle_name: "elf-inspect",
                entry_file: "elf-inspect-worker.py",
                files: &[("elf-inspect-worker.py", ELF_INSPECT_WORKER_PY)],
                args: &[],
                stdin_payload: Some(&payload),
                extra_env: &extra_env,
                cwd: None,
                timeout: Duration::from_secs(20),
                stdout_cap: DEFAULT_NATIVE_WORKER_STDOUT_CAP,
                cancel: Some({
                    let c = ctx.cancel.clone();
                    std::sync::Arc::new(move || c.is_cancelled())
                }),
            })?;
            let body = match outcome {
                NativeWorkerOutcome::Ok { response, .. } => {
                    let avail = response.get("available").and_then(Value::as_bool).unwrap_or(false);
                    json!({
                        "action": "status",
                        "available": avail,
                        "status_kind": if avail { "ready" } else { "blocked_prerequisite" },
                        "worker": response,
                        "setup_hint": "Install `lief` into Craft Anything's managed Python venv (`setup_capabilities_show` / `setup_install_plan`).",
                    })
                }
                NativeWorkerOutcome::MissingDependency(info) => json!({
                    "action": "status",
                    "available": false,
                    "status_kind": "blocked_prerequisite",
                    "missing_dependency": info,
                }),
                NativeWorkerOutcome::Failed { message, stderr, exit_code } => json!({
                    "action": "status",
                    "available": false,
                    "status_kind": "probe_failed",
                    "error": message,
                    "stderr": stderr,
                    "exit_code": exit_code,
                }),
            };
            let ev = EvidenceBuilder::new(
                "elf_lief_inspect",
                Subject { kind: "native".into(), sha256: None, name: Some(("lief").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("LIEF ELF backend status inspected")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        ElfLiefAction::Query => {
            let path_str = p
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`elf_lief_inspect` action `query` requires non-empty `path`."))?;
            let path = Path::new(path_str);
            validate_regular_non_symlink(path, "ELF input", 500 * 1024 * 1024)?;

            let addr_hex = p.address.as_ref().map(|v| parse_u64_address(v, "address").map(|n| format!("0x{n:x}"))).transpose()?;
            let off_hex = p.file_offset.as_ref().map(|v| parse_u64_address(v, "file_offset").map(|n| format!("0x{n:x}"))).transpose()?;

            let payload = json!({
                "action": "query",
                "path": path_str,
                "query_type": p.query_type.as_str(),
                "address": addr_hex,
                "file_offset": off_hex,
                "filter": p.filter,
                "limit": p.limit.clamp(1, 2_000),
                "offset": p.offset,
            });
            let outcome = run_native_python_worker(&NativePythonWorkerRequest {
                store_dir: &store_dir,
                managed_env: &managed_env,
                workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
                explicit_python: explicit_py.as_deref(),
                only_configured_python: ctx.session.settings.engines.only_configured,
                bundle_name: "elf-inspect",
                entry_file: "elf-inspect-worker.py",
                files: &[("elf-inspect-worker.py", ELF_INSPECT_WORKER_PY)],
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
                        let msg = response.get("error").and_then(Value::as_str).unwrap_or("LIEF query failed");
                        let code = if msg.to_ascii_lowercase().contains("no module named 'lief'") || msg.to_ascii_lowercase().contains("import") {
                            ErrorCode::EngineMissing
                        } else {
                            ErrorCode::ProgramFailed
                        };
                        return Err(ToolError::new(code, msg).with_details(response));
                    }
                    let rendered = serde_json::to_string_pretty(&response).unwrap_or_default();
                    let art_dir = artifact_root_for(ctx, "elf");
                    let spill = spill_large_text_artifact(
                        &art_dir,
                        &format!("elf_{}_{}.json", p.query_type.as_str(), &sha256_hex(rendered.as_bytes())[..12]),
                        &rendered,
                        DEFAULT_ELF_QUERY_SPILL_BYTES,
                    )?;
                    let body = json!({
                        "action": "query",
                        "query_type": p.query_type.as_str(),
                        "path": path_str,
                        "duration_ms": duration_ms,
                        "result": if spill.spilled { Value::Null } else { response },
                        "artifact_summary": spill,
                    });
                    let ev = EvidenceBuilder::new(
                        "elf_lief_inspect",
                        Subject { kind: "native".into(), sha256: Some(sha256_hex(rendered.as_bytes())), name: Some(path.display().to_string()) },
                        Environment::builtin(ctx.session.clean_room()),
                    )
                    .summary(format!("LIEF ELF query `{}` completed for {} (spilled={})", p.query_type.as_str(), path.display(), spill.spilled))
                    .result(body)
                    .authority(Authority::OutsideService)
                    .confidence(Confidence::Observed)
                    .coverage(Coverage::complete(1))
                    .build()?;
                    Ok(ToolOutput::evidence(ev))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. so_dump_repair (SoFixer memory dump & structural repair, 4-artifact separation)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SoDumpRepairAction {
    Status,
    Dump,
    Repair,
    DumpAndRepair,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SoDumpRepairParams {
    pub action: SoDumpRepairAction,
    /// Optional original on-disk `.so` sample path (preserved strictly read-only, distinct from dump/repaired).
    #[serde(default)]
    pub original_sample_path: Option<String>,
    /// Memory dump `.so` image path (required for `repair`; output destination for `dump`).
    #[serde(default)]
    pub dump_path: Option<String>,
    /// Mapping manifest JSON path describing memory segments and base address.
    #[serde(default)]
    pub manifest_path: Option<String>,
    /// Output repaired ELF path (must differ from `original_sample_path`, `dump_path`, and `manifest_path`).
    #[serde(default)]
    pub output_path: Option<String>,
    /// Runtime load base address (hex string or u64; required for `repair` unless present in `manifest_path`).
    #[serde(default)]
    pub base_address: Option<Value>,
    /// Target architecture bitness (`32` or `64`; default `64` -> SoFixer64).
    #[serde(default = "d_bits64")]
    pub bits: u32,
    /// Process PID (required for `dump` / `dump_and_repair`).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Loaded module name (required for `dump` / `dump_and_repair`).
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default = "d_elf_timeout")]
    pub timeout: u64,
}

fn d_bits64() -> u32 {
    64
}

fn parse_base_hex_default(raw: &Value) -> Result<u64, ToolError> {
    match raw {
        Value::Number(n) => n.as_u64().ok_or_else(|| ToolError::invalid("`base_address` must be an unsigned 64-bit integer.")),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with('-') {
                return Err(ToolError::invalid("`base_address` must be a non-empty unsigned hex address."));
            }
            let hex = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
            u64::from_str_radix(hex, 16).map_err(|_| ToolError::invalid(format!("Invalid hex `base_address`: '{trimmed}'")))
        }
        _ => Err(ToolError::invalid("`base_address` must be a hex string or integer.")),
    }
}

fn so_dump_repair(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SoDumpRepairParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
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
    let sofixer = probe_native_tool_status("sofixer", &probe_ctx)?;

    match p.action {
        SoDumpRepairAction::Status => {
            let body = json!({
                "action": "status",
                "sofixer": sofixer,
                "artifact_separation_policy": ["original_sample", "memory_dump", "mapping_manifest", "repaired_elf"],
                "limitation": SOFIXER_REPAIR_LIMITATION,
            });
            let ev = EvidenceBuilder::new(
                "so_dump_repair",
                Subject { kind: "native".into(), sha256: None, name: Some(("sofixer").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("SoFixer dump & repair status inspected")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .limitation(Limitation::new("not_runnable", SOFIXER_REPAIR_LIMITATION))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        SoDumpRepairAction::Dump | SoDumpRepairAction::DumpAndRepair => {
            let pid = p.pid.filter(|&v| v > 0).ok_or_else(|| ToolError::invalid("`so_dump_repair` `dump` requires a positive `pid`."))?;
            let module = p
                .module
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`so_dump_repair` `dump` requires non-empty `module` name."))?;
            let frida = probe_native_tool_status("frida", &probe_ctx)?;
            Err(ToolError::new(
                ErrorCode::EngineMissing,
                format!("Live memory dumping for pid={pid}, module='{module}' requires an active Frida/ADB attachment."),
            )
            .with_remediation("Capture the memory image + mapping manifest on the live target or pass an existing `dump_path` to `action: \"repair\"`.")
            .with_details(json!({
                "pid": pid,
                "module": module,
                "frida_available": frida.available,
                "sofixer_available": sofixer.available,
                "artifact_separation": ["original_sample", "memory_dump", "mapping_manifest", "repaired_elf"],
            })))
        }
        SoDumpRepairAction::Repair => {
            if !matches!(p.bits, 32 | 64) {
                return Err(ToolError::invalid(format!("`bits` must be 32 or 64 (got {})", p.bits)));
            }
            let dump_str = p
                .dump_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`so_dump_repair` action `repair` requires non-empty `dump_path`."))?;
            let dump_path = Path::new(dump_str);
            validate_regular_non_symlink(dump_path, "memory dump", 256 * 1024 * 1024)?;

            // Resolve base_address from explicit param or mapping manifest JSON.
            let mut base_from_manifest: Option<u64> = None;
            if let Some(m_str) = p.manifest_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let mp = Path::new(m_str);
                validate_regular_non_symlink(mp, "mapping manifest", 16 * 1024 * 1024)?;
                let m_txt = std::fs::read_to_string(mp).map_err(|e| ToolError::io(mp.display(), e))?;
                let m_val: Value = serde_json::from_str(&m_txt).map_err(|e| ToolError::invalid(format!("Invalid mapping manifest JSON: {e}")))?;
                if let Some(b) = m_val.get("base_address") {
                    base_from_manifest = Some(parse_base_hex_default(b)?);
                }
            }
            let base_addr = match &p.base_address {
                Some(raw) => parse_base_hex_default(raw)?,
                None => base_from_manifest.ok_or_else(|| {
                    ToolError::invalid("`so_dump_repair` action `repair` requires `base_address` (hex) or a `manifest_path` containing `base_address`.")
                })?,
            };

            let out_path = p.output_path.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or_else(|| {
                let stem = dump_path.file_stem().and_then(|s| s.to_str()).unwrap_or("dump");
                artifact_root_for(ctx, "sofixer").join(format!("{stem}.repaired.so"))
            });

            // Enforce strict four-artifact separation: repaired output MUST NOT overwrite original sample, memory dump, or manifest!
            ensure_distinct_output_path(dump_path, &out_path)?;
            if let Some(orig) = p.original_sample_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                ensure_distinct_output_path(Path::new(orig), &out_path)?;
                ensure_distinct_output_path(Path::new(orig), dump_path)?;
            }
            if let Some(m) = p.manifest_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                ensure_distinct_output_path(Path::new(m), &out_path)?;
            }

            if !sofixer.available {
                return Err(ToolError::new(ErrorCode::EngineMissing, format!("SoFixer ({}-bit) is not installed on this host.", p.bits))
                    .with_remediation("Build/install SoFixer32 & SoFixer64 and configure SOFIXER_PATH / Settings -> Engines (`setup_capabilities_show`).")
                    .with_details(json!({
                        "dependency": "sofixer",
                        "bits": p.bits,
                        "base_address": format!("0x{base_addr:x}"),
                        "artifacts": {
                            "original_sample": p.original_sample_path,
                            "memory_dump": dump_str,
                            "mapping_manifest": p.manifest_path,
                            "planned_repaired_elf": out_path.display().to_string(),
                        },
                    })));
            }

            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
            }
            let bin = sofixer.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "SoFixer binary path missing"))?;
            let out = Process::new(&bin)
                .args(["-s", dump_str, "-o", &out_path.display().to_string(), "-m", &format!("0x{base_addr:x}")])
                .timeout(Duration::from_secs(p.timeout.clamp(5, 300)))
                .stdout_cap(1024 * 1024)
                .stderr_cap(1024 * 1024)
                .cancel({
                    let c = ctx.cancel.clone();
                    std::sync::Arc::new(move || c.is_cancelled())
                })
                .label("sofixer")
                .run()?;
            if !out.success {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("SoFixer exited {:?}: {}", out.code, out.end_text().trim())));
            }
            let repaired_bytes = std::fs::read(&out_path).map_err(|e| ToolError::io(out_path.display(), e))?;
            let candidate_valid = repaired_bytes.len() >= 64 && &repaired_bytes[0..4] == b"\x7fELF";
            let digest = sha256_hex(&repaired_bytes);

            let body = json!({
                "action": "repair",
                "success": candidate_valid,
                "base_address": format!("0x{base_addr:x}"),
                "bits": p.bits,
                "candidate_valid": candidate_valid,
                "is_analyzable": candidate_valid,
                "is_runnable": false,
                "artifacts": {
                    "original_sample": p.original_sample_path,
                    "memory_dump": dump_str,
                    "mapping_manifest": p.manifest_path,
                    "repaired_elf": {
                        "path": out_path.display().to_string(),
                        "bytes": repaired_bytes.len(),
                        "sha256": digest,
                    },
                },
                "limitation": SOFIXER_REPAIR_LIMITATION,
            });
            let ev = EvidenceBuilder::new(
                "so_dump_repair",
                Subject { kind: "native".into(), sha256: Some(digest), name: Some(out_path.display().to_string()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("SoFixer reconstructed {} ({} bytes; analyzable={}, runnable=false)", out_path.display(), repaired_bytes.len(), candidate_valid))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Derived)
            .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
            .limitation(Limitation::new("not_runnable", SOFIXER_REPAIR_LIMITATION))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}

// ---------------------------------------------------------------------------
// 3. capability_capa_inspect (Mandiant capa + lossless stdlib JSON normalizer)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapaAction {
    Status,
    Detect,
    Import,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCapaInspectParams {
    pub action: CapaAction,
    /// Target executable path to analyze with `capa` (required for `detect`).
    #[serde(default)]
    pub sample_path: Option<String>,
    /// Existing raw capa v9/v10 JSON report path to normalize offline (required for `import`).
    #[serde(default)]
    pub report_path: Option<String>,
    /// Optional custom capa rules directory.
    #[serde(default)]
    pub rules_path: Option<String>,
    /// Optional capa extractor backend (`auto`, `vivisect`, `dnfile`, `binja`, etc.).
    #[serde(default)]
    pub capa_backend: Option<String>,
    #[serde(default = "d_capa_timeout")]
    pub timeout: u64,
}

fn d_capa_timeout() -> u64 {
    120
}

fn capability_capa_inspect(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CapabilityCapaInspectParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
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
    let capa = probe_native_tool_status("capa", &probe_ctx)?;

    match p.action {
        CapaAction::Status => {
            let body = json!({
                "action": "status",
                "backend": "capa",
                "capa": capa,
                "evidence_role": "static_candidate",
                "is_execution_proof": false,
                "limitation": CAPA_CANDIDATE_LIMITATION,
            });
            let ev = EvidenceBuilder::new(
                "capability_capa_inspect",
                Subject { kind: "native".into(), sha256: None, name: Some(("capa").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("Mandiant capa capability inspector status checked")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .limitation(Limitation::new("static_candidate", CAPA_CANDIDATE_LIMITATION))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        CapaAction::Import => {
            let report_str = p
                .report_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`capability_capa_inspect` action `import` requires non-empty `report_path`."))?;
            let report_path = Path::new(report_str);
            validate_regular_non_symlink(report_path, "capa JSON report", MAX_CAPA_REPORT_BYTES)?;
            normalize_capa_json_file(ctx, &store_dir, &managed_env, report_path, p.timeout)
        }
        CapaAction::Detect => {
            let sample_str = p
                .sample_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`capability_capa_inspect` action `detect` requires non-empty `sample_path`."))?;
            let sample_path = Path::new(sample_str);
            validate_regular_non_symlink(sample_path, "capa sample", MAX_CAPA_SAMPLE_BYTES)?;

            if !capa.available {
                return Err(ToolError::new(
                    ErrorCode::EngineMissing,
                    "Mandiant `capa` executable is not installed on this host.",
                )
                .with_remediation("Install `capa` + `capa-rules` (`setup_capabilities_show` / `setup_install_plan`), or import an existing capa JSON report with `action: \"import\"`.")
                .with_details(json!({
                    "dependency": "capa",
                    "evidence_role": "static_candidate",
                    "reason": capa.reason,
                })));
            }

            let bin = capa.binary_path.ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "capa binary path missing"))?;
            let mut args = vec!["-j".to_string()];
            if let Some(rules) = p.rules_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                args.push("-r".to_string());
                args.push(rules.to_string());
            }
            if let Some(cb) = p.capa_backend.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                args.push("-b".to_string());
                args.push(cb.to_string());
            }
            args.push(sample_str.to_string());

            let out = Process::new(&bin)
                .args(&args)
                .timeout(Duration::from_secs(p.timeout.clamp(10, 600)))
                .stdout_cap(MAX_CAPA_REPORT_BYTES as usize)
                .stderr_cap(512 * 1024)
                .cancel({
                    let c = ctx.cancel.clone();
                    std::sync::Arc::new(move || c.is_cancelled())
                })
                .label("capa")
                .run()?;
            if !out.success {
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("capa exited {:?}: {}", out.code, out.end_text().trim())));
            }

            let art_dir = artifact_root_for(ctx, "capa");
            std::fs::create_dir_all(&art_dir).map_err(|e| ToolError::io(art_dir.display(), e))?;
            let raw_text = out.stdout_text();
            let raw_path = art_dir.join(format!("capa_raw_{}.json", &sha256_hex(raw_text.as_bytes())[..12]));
            craft_anything_platform::fs::write_atomic(&raw_path, raw_text.as_bytes())?;
            normalize_capa_json_file(ctx, &store_dir, &managed_env, &raw_path, p.timeout)
        }
    }
}

fn normalize_capa_json_file(
    ctx: &mut Ctx<'_>,
    store_dir: &Path,
    managed_env: &craft_anything_platform::runtime_env::ManagedEnv,
    report_path: &Path,
    timeout_secs: u64,
) -> Result<ToolOutput, ToolError> {
    let art_dir = artifact_root_for(ctx, "capa");
    std::fs::create_dir_all(&art_dir).map_err(|e| ToolError::io(art_dir.display(), e))?;
    let payload = json!({
        "report_path": report_path.display().to_string(),
        "staging_dir": art_dir.display().to_string(),
        "max_output_bytes": MAX_CAPA_REPORT_BYTES,
    });
    let extra_env = BTreeMap::new();
    let outcome = run_native_python_worker(&NativePythonWorkerRequest {
        store_dir,
        managed_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        explicit_python: None,
        only_configured_python: ctx.session.settings.engines.only_configured,
        bundle_name: "capability-inspect",
        entry_file: "capability-inspect-worker.py",
        files: &[("capability-inspect-worker.py", CAPABILITY_INSPECT_WORKER_PY)],
        args: &[],
        stdin_payload: Some(&payload),
        extra_env: &extra_env,
        cwd: None,
        timeout: Duration::from_secs(timeout_secs.clamp(5, 300)),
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
            if response.get("ok").and_then(Value::as_bool) == Some(false) || response.get("status").and_then(Value::as_str) == Some("error") {
                let msg = response.get("error").or_else(|| response.get("message")).and_then(Value::as_str).unwrap_or("capa JSON normalization failed");
                return Err(ToolError::new(ErrorCode::BadInput, msg).with_details(response));
            }
            let rendered = serde_json::to_string_pretty(&response).unwrap_or_default();
            let spill = spill_large_text_artifact(
                &art_dir,
                &format!("capa_norm_{}.json", &sha256_hex(rendered.as_bytes())[..12]),
                &rendered,
                DEFAULT_ARTIFACT_SPILL_BYTES,
            )?;
            let body = json!({
                "backend": "capa",
                "evidence_role": "static_candidate",
                "is_execution_proof": false,
                "report_path": report_path.display().to_string(),
                "duration_ms": duration_ms,
                "result": if spill.spilled { Value::Null } else { response },
                "artifact_summary": spill,
                "limitation": CAPA_CANDIDATE_LIMITATION,
            });
            let ev = EvidenceBuilder::new(
                "capability_capa_inspect",
                Subject { kind: "native".into(), sha256: Some(sha256_hex(rendered.as_bytes())), name: Some(report_path.display().to_string()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("capa static_candidate report normalized (spilled={})", spill.spilled))
            .result(body)
            .authority(Authority::Reasoning)
            .confidence(Confidence::Derived)
            .coverage(Coverage::complete(1))
            .limitation(Limitation::new("static_candidate", CAPA_CANDIDATE_LIMITATION))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}
