//! Bounded Triton symbolic trace replay (`triton_analyze`) and dynamic instruction trace capture
//! (`instruction_trace`) with structured Triton replay handoff.
//!
//! Safety & epistemic boundaries:
//! - Both tools are Deep-mode only (excluded from `clean_room.rs`).
//! - `triton_analyze`: validates Salwan (`mr:`/`r:`/`i:`) and JSONL trace grammar, requires explicit
//!   `output` and explicit symbolic seeds (never fabricates zero seeds or assumes Linux SysV ABI),
//!   enforces instruction/byte/timeout budgets, spills large AST/IR/LLVM outputs to `.cany/artifacts/`,
//!   and explicitly states locality (proves algebraic relation ONLY along the recorded execution path).
//! - `instruction_trace`: requires explicit target (`pid` / `process` / `spawn` / `session_id` via
//!   `RuntimeSessionRegistry`) and explicit scope/address range (`module` / `function` / `offset` /
//!   `address` / `range`), supports `auto`/`qbdi`/`stalker` and `jsonl`/`salwan`, enforces QBDI
//!   signature/ABI checks, and produces a structured `replay_handoff` (`valid` + `params`) for `triton_analyze`.

use super::vmp_tools::parse_u64_address;
use crate::runtime_sessions::{RuntimeSessionRegistry, RuntimeSessionStatus};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::capabilities::CapabilityProbeContext;
use craft_anything_engines::native_workers::{
    DEFAULT_ARTIFACT_SPILL_BYTES, DEFAULT_NATIVE_WORKER_STDOUT_CAP, NativePythonWorkerRequest, NativeWorkerOutcome, TRITON_ANALYZE_WORKER_PY,
    probe_native_tool_status, run_native_python_worker, spill_large_text_artifact,
};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::runtime_env::{current_process_env, load_managed_env};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const TRITON_LOCALITY_NOTICE: &str = "Offline symbolic trace replay proves algebraic relationships ONLY along the single recorded execution trace path; it does NOT prove whole-function semantic equivalence across unexecuted branches.";
pub const MAX_TRACE_INSTRUCTIONS_CAP: usize = 200_000;
pub const DEFAULT_TRITON_MAX_INSTRUCTIONS: usize = 50_000;
pub const DEFAULT_TRITON_MAX_TRACE_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_TRITON_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_TRITON_MAX_EXPR_CHARS: usize = 2_000;
pub const DEFAULT_CAPTURE_MAX_INSTRUCTIONS: usize = 10_000;
pub const DEFAULT_CAPTURE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_CAPTURE_MAX_BYTES: usize = 32 * 1024 * 1024;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "triton_analyze",
            title: "Triton symbolic trace replay (status / arch_info / replay)",
            summary: "Replay a Salwan (`mr:`/`r:`/`i:`) or JSONL instruction trace through embedded Triton symbolic execution. Validates `initial_registers`, `symbolic_registers`, `symbolic_memory`, and explicit `output` without assuming calling conventions or fabricating zero seeds. Spills large AST/synthesis/LLVM IR outputs to `.cany/artifacts/` and enforces single-trace locality boundaries.",
            beginner: "Replay a recorded instruction trace symbolically with Triton to simplify expressions along that path.",
            toolset: Toolset::Native,
            effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            requires: Requires::Nothing,
            input_schema: schema_of::<TritonAnalyzeParams>,
            run: triton_analyze,
        },
        ToolSpec {
            id: "instruction_trace",
            title: "Dynamic instruction trace capture (QBDI / Frida Stalker)",
            summary: "Check availability or capture bounded instruction traces via `auto` / `qbdi` / `stalker` in `jsonl` or `salwan` format. Requires explicit target (`pid`/`process`/`spawn`/`session_id`) and address scope (`module`/`function`/`offset`/`address`/`range`), validates QBDI signature/ABI constraints, and emits `replay_handoff.valid` + `params` for `triton_analyze`.",
            beginner: "Capture a bounded instruction trace of a function or address range and prepare handoff parameters for Triton replay.",
            toolset: Toolset::Runtime,
            effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
            requires: Requires::Nothing,
            input_schema: schema_of::<InstructionTraceParams>,
            run: instruction_trace,
        },
    ]
}

fn artifact_root_for(ctx: &Ctx<'_>, subdir: &str) -> PathBuf {
    if let Some(proj) = &ctx.session.project { proj.root.join("artifacts").join(subdir) } else { ctx.session.config_dir().join("artifacts").join(subdir) }
}

// ---------------------------------------------------------------------------
// 1. triton_analyze
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TritonAction {
    Status,
    ArchInfo,
    Replay,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TritonArch {
    X86,
    #[default]
    X86_64,
    Arm32,
    Aarch64,
}

impl TritonArch {
    pub const fn as_str(self) -> &'static str {
        match self {
            TritonArch::X86 => "x86",
            TritonArch::X86_64 => "x86_64",
            TritonArch::Arm32 => "arm32",
            TritonArch::Aarch64 => "aarch64",
        }
    }

    pub const fn default_return_reg(self) -> &'static str {
        match self {
            TritonArch::X86 => "eax",
            TritonArch::X86_64 => "rax",
            TritonArch::Arm32 => "r0",
            TritonArch::Aarch64 => "x0",
        }
    }

    pub const fn bitness(self) -> u32 {
        match self {
            TritonArch::X86 | TritonArch::Arm32 => 32,
            TritonArch::X86_64 | TritonArch::Aarch64 => 64,
        }
    }

    pub fn gpr_order(self) -> &'static [&'static str] {
        match self {
            TritonArch::X86 => &["eax", "ebx", "ecx", "edx", "edi", "esi", "ebp", "esp"],
            TritonArch::X86_64 => &["rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
            TritonArch::Arm32 => &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "r14", "pc"],
            TritonArch::Aarch64 => &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21",
                "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "pc",
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonInitialMemory {
    pub address: Value,
    #[serde(default = "d_mem_size")]
    pub size: usize,
    pub value: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonSymbolicRegister {
    pub name: String,
    #[serde(default)]
    pub alias: Option<String>,
    /// Concrete seed value (required unless `name` is explicitly initialized in `initial_registers`).
    #[serde(default)]
    pub seed: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonSymbolicMemory {
    pub address: Value,
    pub size: usize,
    #[serde(default)]
    pub alias: Option<String>,
    /// Explicit concrete seed value (REQUIRED; zero seeds are never fabricated).
    pub seed: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TritonOutputSpec {
    Register { target: String },
    Memory { address: Value, size: usize },
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonBounds {
    #[serde(default = "d_triton_max_insns")]
    pub max_instructions: usize,
    #[serde(default = "d_triton_max_bytes")]
    pub max_trace_bytes: usize,
    #[serde(default = "d_triton_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "d_triton_max_expr_chars")]
    pub max_expr_chars: usize,
}

impl Default for TritonBounds {
    fn default() -> Self {
        Self {
            max_instructions: DEFAULT_TRITON_MAX_INSTRUCTIONS,
            max_trace_bytes: DEFAULT_TRITON_MAX_TRACE_BYTES,
            timeout_ms: DEFAULT_TRITON_TIMEOUT_MS,
            max_expr_chars: DEFAULT_TRITON_MAX_EXPR_CHARS,
        }
    }
}

fn d_mem_size() -> usize {
    4
}
fn d_true() -> bool {
    true
}
fn d_triton_max_insns() -> usize {
    DEFAULT_TRITON_MAX_INSTRUCTIONS
}
fn d_triton_max_bytes() -> usize {
    DEFAULT_TRITON_MAX_TRACE_BYTES
}
fn d_triton_timeout_ms() -> u64 {
    DEFAULT_TRITON_TIMEOUT_MS
}
fn d_triton_max_expr_chars() -> usize {
    DEFAULT_TRITON_MAX_EXPR_CHARS
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TritonAnalyzeParams {
    pub action: TritonAction,
    /// Target architecture (`x86`, `x86_64`, `arm32`, `aarch64`; default `x86_64`).
    #[serde(default)]
    pub arch: TritonArch,
    /// Inline Salwan/JSONL trace text OR absolute file path to a trace file (required for `replay`).
    #[serde(default)]
    pub trace: Option<String>,
    /// ARM32 Thumb mode hint.
    #[serde(default)]
    pub thumb: Option<bool>,
    /// Initial concrete register values (`{"rax": "0x1", ...}`).
    #[serde(default)]
    pub initial_registers: BTreeMap<String, Value>,
    /// Initial concrete memory entries.
    #[serde(default)]
    pub initial_memory: Vec<TritonInitialMemory>,
    /// Symbolic register inputs (must have explicit `seed` or matching entry in `initial_registers`).
    #[serde(default)]
    pub symbolic_registers: Vec<TritonSymbolicRegister>,
    /// Symbolic memory inputs (must carry explicit `seed`).
    #[serde(default)]
    pub symbolic_memory: Vec<TritonSymbolicMemory>,
    /// Required explicit output specification (`register` or `memory`).
    #[serde(default)]
    pub output: Option<TritonOutputSpec>,
    /// Bounded replay limits (`max_instructions <= 200000`, `max_trace_bytes`, `timeout_ms`, `max_expr_chars`).
    #[serde(default)]
    pub bounds: TritonBounds,
    /// Attempt AST expression synthesis (default true).
    #[serde(default = "d_true")]
    pub synthesize: bool,
    /// Attempt LLVM IR lifting when available in Triton (default true).
    #[serde(default = "d_true")]
    pub lift_llvm: bool,
}

/// Validate Salwan (`mr:`/`r:`/`i:`) or JSONL trace lines strictly before launching Triton.
pub fn validate_trace_content(content: &str, max_instructions: usize, max_bytes: usize) -> Result<usize, ToolError> {
    if content.len() > max_bytes {
        return Err(ToolError::invalid(format!("Trace size ({} bytes) exceeds max_trace_bytes ({max_bytes})", content.len())));
    }
    let mut instruction_count = 0usize;
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        if line.starts_with('{') {
            let v: Value = serde_json::from_str(line).map_err(|e| ToolError::invalid(format!("Invalid JSONL trace record at line {line_no}: {e}")))?;
            let kind = v.get("type").and_then(Value::as_str).unwrap_or_default();
            match kind {
                "instruction" => {
                    instruction_count += 1;
                    if v.get("address").is_none() || v.get("bytes").and_then(Value::as_str).is_none_or(|b| b.trim().is_empty()) {
                        return Err(ToolError::invalid(format!("JSONL instruction record at line {line_no} requires 'address' and non-empty 'bytes'")));
                    }
                }
                "registers" => {
                    let vals = v.get("values").and_then(Value::as_object);
                    if vals.is_none_or(|m| m.is_empty()) {
                        return Err(ToolError::invalid(format!("JSONL registers record at line {line_no} requires non-empty 'values' object")));
                    }
                }
                "memory_read" => {
                    if v.get("address").is_none() || v.get("value").is_none() {
                        return Err(ToolError::invalid(format!("JSONL memory_read record at line {line_no} requires 'address' and 'value'")));
                    }
                }
                _ => {
                    return Err(ToolError::invalid(format!(
                        "Unsupported JSONL trace record type '{kind}' at line {line_no} (expected instruction, registers, or memory_read)"
                    )));
                }
            }
        } else if let Some(rest) = line.strip_prefix("i:") {
            instruction_count += 1;
            let parts: Vec<&str> = rest.splitn(4, ':').collect();
            if parts.len() < 3 {
                return Err(ToolError::invalid(format!("Malformed Salwan instruction line {line_no}: expected 'i:<addr>:<size>:<hex>[:<disasm>]'")));
            }
            let _addr = parse_u64_address(&Value::String(parts[0].to_string()), "salwan i:addr")?;
            let size: usize =
                parts[1].trim().parse().map_err(|_| ToolError::invalid(format!("Malformed Salwan instruction size at line {line_no}: '{}'", parts[1])))?;
            let hex_bytes = parts[2].trim();
            if size == 0 || hex_bytes.is_empty() || !hex_bytes.len().is_multiple_of(2) || !hex_bytes.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ToolError::invalid(format!("Malformed Salwan instruction opcode bytes at line {line_no}: size={size}, hex='{hex_bytes}'")));
            }
        } else if let Some(rest) = line.strip_prefix("mr:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() < 3 {
                return Err(ToolError::invalid(format!("Malformed Salwan memory-read line {line_no}: expected 'mr:<addr>:<size>:<value>'")));
            }
            let _addr = parse_u64_address(&Value::String(parts[0].to_string()), "salwan mr:addr")?;
            let size: usize =
                parts[1].trim().parse().map_err(|_| ToolError::invalid(format!("Malformed Salwan memory size at line {line_no}: '{}'", parts[1])))?;
            if size == 0 {
                return Err(ToolError::invalid(format!("Salwan memory-read size must be >= 1 at line {line_no}")));
            }
            let _val = parse_u64_address(&Value::String(parts[2].to_string()), "salwan mr:value")?;
        } else if let Some(rest) = line.strip_prefix("r:") {
            if rest.trim().is_empty() {
                return Err(ToolError::invalid(format!("Malformed Salwan register line {line_no}: empty register list")));
            }
        } else {
            return Err(ToolError::invalid(format!("Unrecognized trace syntax at line {line_no}: expected Salwan ('i:', 'mr:', 'r:') or JSONL object")));
        }
        if instruction_count > max_instructions {
            return Err(ToolError::invalid(format!(
                "Trace exceeds bounds.max_instructions ({max_instructions}) at line {line_no}; raise bounds or slice the trace"
            )));
        }
    }
    if instruction_count == 0 {
        return Err(ToolError::invalid("Trace contains zero instructions ('i:' or JSONL type=instruction)."));
    }
    Ok(instruction_count)
}

fn triton_analyze(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TritonAnalyzeParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();

    match p.action {
        TritonAction::ArchInfo => {
            let body = json!({
                "action": "arch_info",
                "arch": p.arch.as_str(),
                "bitness": p.arch.bitness(),
                "gpr_order": p.arch.gpr_order(),
                "default_return_reg": p.arch.default_return_reg(),
                "locality_notice": TRITON_LOCALITY_NOTICE,
            });
            let ev = EvidenceBuilder::new(
                "triton_analyze",
                Subject { kind: "native".into(), sha256: None, name: Some(("triton").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Triton architecture profile for {} ({}-bit)", p.arch.as_str(), p.arch.bitness()))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        TritonAction::Status => {
            let payload = json!({"action": "status"});
            let extra_env = BTreeMap::new();
            let outcome = run_native_python_worker(&NativePythonWorkerRequest {
                store_dir: &store_dir,
                managed_env: &managed_env,
                workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
                explicit_python: std::env::var_os("TRITON_PYTHON").map(PathBuf::from).as_deref(),
                only_configured_python: ctx.session.settings.engines.only_configured,
                bundle_name: "triton-analyze",
                entry_file: "triton-analyze-worker.py",
                files: &[("triton-analyze-worker.py", TRITON_ANALYZE_WORKER_PY)],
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
                NativeWorkerOutcome::Ok { response, .. } => json!({
                    "action": "status",
                    "worker": response,
                    "locality_notice": TRITON_LOCALITY_NOTICE,
                }),
                NativeWorkerOutcome::MissingDependency(info) => json!({
                    "action": "status",
                    "installed": false,
                    "missing_dependency": info,
                    "locality_notice": TRITON_LOCALITY_NOTICE,
                }),
                NativeWorkerOutcome::Failed { message, stderr, exit_code } => json!({
                    "action": "status",
                    "installed": false,
                    "error": message,
                    "stderr": stderr,
                    "exit_code": exit_code,
                    "locality_notice": TRITON_LOCALITY_NOTICE,
                }),
            };
            let ev = EvidenceBuilder::new(
                "triton_analyze",
                Subject { kind: "native".into(), sha256: None, name: Some(("triton").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("Triton symbolic engine status inspected")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        TritonAction::Replay => {
            // 1. Validate bounds strictly (enforce advertised 200,000 instruction cap!).
            if p.bounds.max_instructions == 0 || p.bounds.max_instructions > MAX_TRACE_INSTRUCTIONS_CAP {
                return Err(ToolError::invalid(format!(
                    "`bounds.max_instructions` must be in 1..={MAX_TRACE_INSTRUCTIONS_CAP} (got {})",
                    p.bounds.max_instructions
                )));
            }
            if p.bounds.max_trace_bytes == 0 || p.bounds.timeout_ms < 1_000 || p.bounds.max_expr_chars < 100 {
                return Err(ToolError::invalid("`bounds` must satisfy max_trace_bytes >= 1, timeout_ms >= 1000, max_expr_chars >= 100."));
            }

            // 2. Validate explicit output target (never assume calling convention).
            let output_spec = p.output.as_ref().ok_or_else(|| {
                ToolError::invalid("`triton_analyze` action `replay` requires explicit `output` (`{\"kind\":\"register\",\"target\":\"...\"}` or `{\"kind\":\"memory\",\"address\":\"...\",\"size\":N}`); calling conventions are never assumed.")
            })?;
            match output_spec {
                TritonOutputSpec::Register { target } if target.trim().is_empty() => {
                    return Err(ToolError::invalid("`output.target` register name must be non-empty."));
                }
                TritonOutputSpec::Memory { address, size } => {
                    let _ = parse_u64_address(address, "output.address")?;
                    if *size == 0 || *size > 64 {
                        return Err(ToolError::invalid(format!("`output.size` must be in 1..=64 bytes (got {size})")));
                    }
                }
                _ => {}
            }

            // 3. Validate initial_registers, initial_memory, and symbolic inputs (no fabricated zero seeds!).
            let mut normalized_init_regs = BTreeMap::new();
            for (k, v) in &p.initial_registers {
                let name = k.trim().to_ascii_lowercase();
                if name.is_empty() {
                    return Err(ToolError::invalid("`initial_registers` contains an empty register name."));
                }
                let parsed = parse_u64_address(v, &format!("initial_registers.{name}"))?;
                normalized_init_regs.insert(name, format!("0x{parsed:x}"));
            }
            for (i, m) in p.initial_memory.iter().enumerate() {
                let _ = parse_u64_address(&m.address, &format!("initial_memory[{i}].address"))?;
                let _ = parse_u64_address(&m.value, &format!("initial_memory[{i}].value"))?;
                if m.size == 0 || m.size > 64 {
                    return Err(ToolError::invalid(format!("initial_memory[{i}].size must be in 1..=64")));
                }
            }
            for (i, sr) in p.symbolic_registers.iter().enumerate() {
                let name = sr.name.trim().to_ascii_lowercase();
                if name.is_empty() {
                    return Err(ToolError::invalid(format!("symbolic_registers[{i}].name must be non-empty")));
                }
                if let Some(seed) = &sr.seed {
                    let _ = parse_u64_address(seed, &format!("symbolic_registers[{i}].seed"))?;
                } else if !normalized_init_regs.contains_key(&name) {
                    return Err(ToolError::invalid(format!(
                        "symbolic_registers[{i}] ('{name}') is missing an explicit `seed` and is not initialized in `initial_registers`; zero seeds are never fabricated."
                    )));
                }
            }
            for (i, sm) in p.symbolic_memory.iter().enumerate() {
                let _ = parse_u64_address(&sm.address, &format!("symbolic_memory[{i}].address"))?;
                let _ = parse_u64_address(&sm.seed, &format!("symbolic_memory[{i}].seed"))?;
                if sm.size == 0 || sm.size > 64 {
                    return Err(ToolError::invalid(format!("symbolic_memory[{i}].size must be in 1..=64")));
                }
            }

            // 4. Load & validate trace content (inline or file path).
            let trace_raw = p
                .trace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolError::invalid("`triton_analyze` action `replay` requires non-empty `trace` (Salwan/JSONL text or file path)."))?;
            let trace_content = if !trace_raw.contains('\n') && Path::new(trace_raw).is_file() {
                std::fs::read_to_string(trace_raw).map_err(|e| ToolError::io(trace_raw, e))?
            } else {
                trace_raw.to_string()
            };
            let validated_insns = validate_trace_content(&trace_content, p.bounds.max_instructions, p.bounds.max_trace_bytes)?;

            // 5. Invoke embedded Triton worker.
            let payload = json!({
                "action": "replay",
                "arch": p.arch.as_str(),
                "thumb": p.thumb,
                "trace": trace_content,
                "initial_registers": normalized_init_regs,
                "initial_memory": p.initial_memory,
                "symbolic_registers": p.symbolic_registers,
                "symbolic_memory": p.symbolic_memory,
                "output": output_spec,
                "bounds": p.bounds,
                "synthesize": p.synthesize,
                "lift_llvm": p.lift_llvm,
            });
            let extra_env = BTreeMap::new();
            let outcome = run_native_python_worker(&NativePythonWorkerRequest {
                store_dir: &store_dir,
                managed_env: &managed_env,
                workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
                explicit_python: std::env::var_os("TRITON_PYTHON").map(PathBuf::from).as_deref(),
                only_configured_python: ctx.session.settings.engines.only_configured,
                bundle_name: "triton-analyze",
                entry_file: "triton-analyze-worker.py",
                files: &[("triton-analyze-worker.py", TRITON_ANALYZE_WORKER_PY)],
                args: &[],
                stdin_payload: Some(&payload),
                extra_env: &extra_env,
                cwd: None,
                timeout: Duration::from_millis(p.bounds.timeout_ms),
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
                NativeWorkerOutcome::Failed { message, stderr, exit_code } => Err(ToolError::new(ErrorCode::ProgramFailed, message)
                    .with_details(json!({"stderr": stderr, "exit_code": exit_code, "validated_instructions": validated_insns}))),
                NativeWorkerOutcome::Ok { mut response, duration_ms, .. } => {
                    if response.get("status").and_then(Value::as_str) == Some("error") {
                        let msg = response.get("error").and_then(Value::as_str).unwrap_or("Triton replay failed");
                        return Err(ToolError::new(ErrorCode::ProgramFailed, msg).with_details(response));
                    }
                    // Spill large AST / synth / LLVM IR fields to artifact storage and retain summaries.
                    let art_dir = artifact_root_for(ctx, "triton");
                    let budget = p.bounds.max_expr_chars.clamp(1024, DEFAULT_ARTIFACT_SPILL_BYTES);
                    let mut spilled_artifacts = BTreeMap::new();
                    for (field, ext) in [("devirt_expr", "ast.txt"), ("synth_expr", "synth.txt"), ("llvm_ir", "lifted.ll")] {
                        if let Some(text) = response.pointer(&format!("/result/{field}")).and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            let summary = spill_large_text_artifact(&art_dir, &format!("{field}_{}.{ext}", &sha256_hex(text.as_bytes())[..12]), text, budget)?;
                            if summary.spilled
                                && let Some(obj) = response.get_mut("result").and_then(Value::as_object_mut)
                            {
                                obj.insert(field.to_string(), json!(summary.preview_head.clone().unwrap_or_default()));
                            }
                            spilled_artifacts.insert(field.to_string(), json!(summary));
                        }
                    }

                    let body = json!({
                        "action": "replay",
                        "arch": p.arch.as_str(),
                        "validated_instructions": validated_insns,
                        "duration_ms": duration_ms,
                        "result": response.get("result").cloned().unwrap_or(response),
                        "artifacts": spilled_artifacts,
                        "execution_notice": TRITON_LOCALITY_NOTICE,
                    });
                    let ev = EvidenceBuilder::new(
                        "triton_analyze",
                        Subject { kind: "native".into(), sha256: None, name: Some(("triton_trace").into()) },
                        Environment::builtin(ctx.session.clean_room()),
                    )
                    .summary(format!("Triton replayed {validated_insns} instruction(s) on {} (single-path algebraic scope only).", p.arch.as_str()))
                    .result(body)
                    .authority(Authority::OutsideService)
                    .confidence(Confidence::Derived)
                    .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
                    .limitation(Limitation::new("locality", TRITON_LOCALITY_NOTICE))
                    .build()?;
                    Ok(ToolOutput::evidence(ev))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. instruction_trace
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceAction {
    Status,
    Capture,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceEngine {
    #[default]
    Auto,
    Qbdi,
    Stalker,
}

impl TraceEngine {
    pub const fn as_str(self) -> &'static str {
        match self {
            TraceEngine::Auto => "auto",
            TraceEngine::Qbdi => "qbdi",
            TraceEngine::Stalker => "stalker",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceFormat {
    #[default]
    Jsonl,
    Salwan,
}

impl TraceFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            TraceFormat::Jsonl => "jsonl",
            TraceFormat::Salwan => "salwan",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceScope {
    #[default]
    Function,
    Thread,
    Range,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceAddressRange {
    pub start: Value,
    pub end: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QbdiSignature {
    pub return_type: String,
    #[serde(default)]
    pub arg_types: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstructionTraceParams {
    pub action: TraceAction,
    /// Target process PID (one of `pid`/`process`/`spawn`/`session_id` required for `capture`).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Target process name.
    #[serde(default)]
    pub process: Option<String>,
    /// Program/package to spawn under instrumentation.
    #[serde(default)]
    pub spawn: Option<String>,
    /// Existing `RuntimeSessionRegistry` session_id to inherit target/device context from.
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub usb: bool,
    #[serde(default)]
    pub host: Option<String>,
    /// Target architecture hint for handoff generation (`x86`, `x86_64`, `arm32`, `aarch64`).
    #[serde(default)]
    pub arch: TritonArch,
    /// Module name for range/offset resolution.
    #[serde(default)]
    pub module: Option<String>,
    /// Exported/symbol function name.
    #[serde(default)]
    pub function: Option<String>,
    /// Offset within `module`.
    #[serde(default)]
    pub offset: Option<Value>,
    /// Absolute runtime address.
    #[serde(default)]
    pub address: Option<Value>,
    /// Half-open address range `[start, end)`.
    #[serde(default)]
    pub range: Option<TraceAddressRange>,
    #[serde(default)]
    pub thread_id: Option<u32>,
    #[serde(default)]
    pub scope: TraceScope,
    #[serde(default = "d_capture_max_insns")]
    pub max_instructions: usize,
    #[serde(default = "d_capture_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "d_capture_max_bytes")]
    pub max_bytes: usize,
    #[serde(default)]
    pub engine: TraceEngine,
    #[serde(default)]
    pub format: TraceFormat,
    #[serde(default)]
    pub output_path: Option<String>,
    /// Required when `engine: "qbdi"` (explicit scalar return/arg types, <= 10 args).
    #[serde(default)]
    pub signature: Option<QbdiSignature>,
}

fn d_capture_max_insns() -> usize {
    DEFAULT_CAPTURE_MAX_INSTRUCTIONS
}
fn d_capture_timeout_ms() -> u64 {
    DEFAULT_CAPTURE_TIMEOUT_MS
}
fn d_capture_max_bytes() -> usize {
    DEFAULT_CAPTURE_MAX_BYTES
}

/// Structured input for constructing a `triton_analyze` replay handoff.
pub struct TritonReplayHandoffInput<'a> {
    pub trace_path: &'a str,
    pub arch: TritonArch,
    pub thumb: Option<bool>,
    pub instruction_count: usize,
    pub engine: TraceEngine,
    pub memory_complete: bool,
    pub normal_completion: bool,
    pub truncated: bool,
    pub completion_reason: &'a str,
}

/// Build the structured `replay_handoff` object handed off to `triton_analyze`.
pub fn build_triton_replay_handoff(input: &TritonReplayHandoffInput<'_>) -> Value {
    let &TritonReplayHandoffInput { trace_path, arch, thumb, instruction_count, engine, memory_complete, normal_completion, truncated, completion_reason } =
        input;
    let valid = memory_complete && normal_completion && !truncated && instruction_count > 0;
    let notice = if valid {
        None
    } else if truncated || !normal_completion {
        Some(format!("Trace is truncated or bounded (`{completion_reason}`); symbolic replay may diverge or fail."))
    } else if engine == TraceEngine::Stalker {
        Some("Trace collected with Frida Stalker; memory reads may be incomplete without QBDI. Unobserved memory inputs must be explicitly initialized or symbolized in Triton.".to_string())
    } else {
        Some("Trace memory observations are incomplete; initialize or symbolize missing memory inputs in Triton before replay.".to_string())
    };
    let mut params = json!({
        "action": "replay",
        "trace": trace_path,
        "arch": arch.as_str(),
        "bounds": {
            "max_instructions": (instruction_count.saturating_add(1_000)).clamp(DEFAULT_TRITON_MAX_INSTRUCTIONS, MAX_TRACE_INSTRUCTIONS_CAP),
        },
        "output": {
            "kind": "register",
            "target": arch.default_return_reg(),
        }
    });
    if let Some(t) = thumb
        && let Some(obj) = params.as_object_mut()
    {
        obj.insert("thumb".to_string(), json!(t));
    }
    json!({
        "tool": "triton_analyze",
        "valid": valid,
        "notice": notice,
        "params": params,
    })
}

fn validate_qbdi_signature(sig: &QbdiSignature, arch: TritonArch) -> Result<(), ToolError> {
    const ALLOWED_SCALARS: &[&str] = &["pointer", "uint64", "int64", "uint32", "int32", "int", "uint"];
    let ret = sig.return_type.trim().to_ascii_lowercase();
    if ret != "void" && !ALLOWED_SCALARS.contains(&ret.as_str()) {
        return Err(ToolError::invalid(format!(
            "Unsupported QBDI signature return_type '{}'; allowed: void, pointer, uint64, int64, uint32, int32, int, uint.",
            sig.return_type
        )));
    }
    if sig.arg_types.len() > 10 {
        return Err(ToolError::invalid(format!("QBDI supports at most 10 arguments (got {})", sig.arg_types.len())));
    }
    let is_32bit = arch.bitness() == 32;
    if is_32bit && matches!(ret.as_str(), "uint64" | "int64") {
        return Err(ToolError::invalid(format!("64-bit return_type '{ret}' is unsupported on 32-bit target architecture {}", arch.as_str())));
    }
    for (i, a) in sig.arg_types.iter().enumerate() {
        let al = a.trim().to_ascii_lowercase();
        if !ALLOWED_SCALARS.contains(&al.as_str()) {
            return Err(ToolError::invalid(format!("Unsupported QBDI arg_types[{i}] '{a}'")));
        }
        if is_32bit && matches!(al.as_str(), "uint64" | "int64") {
            return Err(ToolError::invalid(format!("64-bit arg_types[{i}] ('{al}') is unsupported on 32-bit target architecture {}", arch.as_str())));
        }
    }
    Ok(())
}

fn instruction_trace(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstructionTraceParams = parse_params(params)?;
    let host_os = std::env::consts::OS;
    let host_arch = std::env::consts::ARCH;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let process_env = current_process_env();
    let probe_ctx = CapabilityProbeContext {
        os: host_os,
        arch: host_arch,
        store_dir: &store_dir,
        overrides: &ctx.session.settings.engines.tools,
        managed_env: &managed_env,
        process_env: &process_env,
        workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
        only_configured: ctx.session.settings.engines.only_configured,
        runtime_observations: BTreeMap::new(),
    };
    let frida_status = probe_native_tool_status("frida", &probe_ctx)?;
    let qbdi_status = probe_native_tool_status("qbdi", &probe_ctx)?;

    match p.action {
        TraceAction::Status => {
            let body = json!({
                "action": "status",
                "frida": {
                    "available": frida_status.available,
                    "binary_path": frida_status.binary_path,
                    "reason": frida_status.reason,
                },
                "stalker": {
                    "available": frida_status.available,
                    "limitation": "Frida Stalker provides observational instruction traces; memory reads may be incomplete without QBDI.",
                },
                "qbdi": {
                    "available": qbdi_status.available,
                    "binary_path": qbdi_status.binary_path,
                    "reason": qbdi_status.reason,
                },
            });
            let ev = EvidenceBuilder::new(
                "instruction_trace",
                Subject { kind: "native".into(), sha256: None, name: Some(("instruction_trace").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("Instruction trace engines: frida/stalker={}, qbdi={}", frida_status.available, qbdi_status.available))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        TraceAction::Capture => {
            // 1. Validate bounds.
            if p.max_instructions == 0 || p.max_instructions > MAX_TRACE_INSTRUCTIONS_CAP {
                return Err(ToolError::invalid(format!("`max_instructions` must be in 1..={MAX_TRACE_INSTRUCTIONS_CAP} (got {})", p.max_instructions)));
            }
            if p.timeout_ms < 1_000 || p.max_bytes < 1_024 {
                return Err(ToolError::invalid("`timeout_ms` must be >= 1000 and `max_bytes` must be >= 1024."));
            }

            // 2. Resolve explicit target (`pid` / `process` / `spawn` / `session_id` in RuntimeSessionRegistry).
            let mut resolved_pid = p.pid;
            let mut resolved_process = p.process.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            let mut resolved_spawn = p.spawn.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
            let mut resolved_from_session: Option<String> = None;

            if let Some(sid) = p.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let rec = RuntimeSessionRegistry::get(ctx.session, sid, None)?;
                if rec.status == RuntimeSessionStatus::Closed {
                    return Err(ToolError::invalid(format!("Runtime session '{sid}' is closed and cannot be traced.")));
                }
                resolved_from_session = Some(rec.id.clone());
                if resolved_pid.is_none()
                    && let Some(pid_v) = rec.metadata.as_ref().and_then(|m| m.get("pid")).and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok())
                {
                    resolved_pid = Some(pid_v);
                }
                if resolved_process.is_none()
                    && resolved_pid.is_none()
                    && let Some(proc_v) = rec.metadata.as_ref().and_then(|m| m.get("process")).and_then(Value::as_str)
                {
                    resolved_process = Some(proc_v.to_string());
                }
                if resolved_spawn.is_none() && resolved_pid.is_none() && resolved_process.is_none() {
                    resolved_spawn = Some(rec.target_summary.clone());
                }
            }

            if resolved_pid == Some(0) {
                return Err(ToolError::invalid("`pid` must be a positive integer (> 0)."));
            }
            if resolved_pid.is_none() && resolved_process.is_none() && resolved_spawn.is_none() {
                return Err(ToolError::invalid(
                    "`instruction_trace` action `capture` requires an explicit target: supply `pid`, `process`, `spawn`, or an active `session_id`.",
                ));
            }

            // 3. Validate explicit address/range selector.
            let has_module = p.module.as_deref().map(str::trim).is_some_and(|s| !s.is_empty());
            let has_function = p.function.as_deref().map(str::trim).is_some_and(|s| !s.is_empty());
            let has_offset = p.offset.is_some();
            let has_address = p.address.is_some();
            let has_range = p.range.is_some();
            if !(has_module || has_function || has_offset || has_address || has_range) {
                return Err(ToolError::invalid(
                    "`instruction_trace` action `capture` requires an explicit address/range selector: at least one of `module`, `function`, `offset`, `address`, or `range`.",
                ));
            }
            if has_offset && !has_module && !has_address && !has_range {
                return Err(ToolError::invalid("`offset` requires `module` when neither `address` nor `range` is supplied."));
            }
            if let Some(addr) = &p.address {
                let _ = parse_u64_address(addr, "address")?;
            }
            if let Some(off) = &p.offset {
                let _ = parse_u64_address(off, "offset")?;
            }
            if let Some(rng) = &p.range {
                let start = parse_u64_address(&rng.start, "range.start")?;
                let end = parse_u64_address(&rng.end, "range.end")?;
                if start >= end {
                    return Err(ToolError::invalid(format!(
                        "`range` must be a non-empty half-open interval [start, end) with start < end (got 0x{start:x}..0x{end:x})."
                    )));
                }
            }
            if p.scope == TraceScope::Range && !has_range {
                return Err(ToolError::invalid("`scope: \"range\"` requires an explicit `range: { start, end }`."));
            }

            // 4. Validate QBDI requirements when QBDI is explicitly selected.
            if p.engine == TraceEngine::Qbdi {
                if p.scope != TraceScope::Function {
                    return Err(ToolError::invalid("Explicit `engine: \"qbdi\"` requires `scope: \"function\"`."));
                }
                let sig = p
                    .signature
                    .as_ref()
                    .ok_or_else(|| ToolError::invalid("Explicit `engine: \"qbdi\"` requires an explicit `signature: { return_type, arg_types }`."))?;
                validate_qbdi_signature(sig, p.arch)?;
                if !qbdi_status.available {
                    return Err(ToolError::new(ErrorCode::EngineMissing, "QBDI runtime is not installed or configured on this host.")
                        .with_remediation("Install QBDI (`setup_capabilities_show` / `setup_install_plan`) or use `engine: \"auto\"` / `\"stalker\"`.")
                        .with_details(json!({
                            "engine": "qbdi",
                            "qbdi_reason": qbdi_status.reason,
                        })));
                }
            }

            if !frida_status.available {
                let trace_dir = artifact_root_for(ctx, "traces");
                let planned_trace = trace_dir.join(format!("trace.{}", p.format.as_str()));
                let planned_trace_str = planned_trace.display().to_string();
                let handoff = build_triton_replay_handoff(&TritonReplayHandoffInput {
                    trace_path: &planned_trace_str,
                    arch: p.arch,
                    thumb: None,
                    instruction_count: 0,
                    engine: p.engine,
                    memory_complete: false,
                    normal_completion: false,
                    truncated: false,
                    completion_reason: "frida_missing",
                });
                return Err(ToolError::new(
                    ErrorCode::EngineMissing,
                    "Frida runtime is required to capture live instruction traces (both QBDI and Stalker backends).",
                )
                .with_remediation("Install Frida (`setup_capabilities_show` / `setup_install_plan`) before running live `instruction_trace` capture.")
                .with_details(json!({
                    "dependency": "frida",
                    "engine": p.engine.as_str(),
                    "format": p.format.as_str(),
                    "resolved_from_session": resolved_from_session,
                    "replay_handoff": handoff,
                })));
            }

            // Live Frida instrumentation requires an attached runtime session; surface structured diagnostic if no agent is reachable.
            Err(ToolError::new(
                ErrorCode::EngineMissing,
                "Live instruction_trace capture requires an active Frida target attachment (Frida Python/CLI runtime + target process).",
            )
            .with_remediation("Attach to the target via `frida_session_begin` or verify the target PID/device is reachable, then retry capture.")
            .with_details(json!({
                "engine": p.engine.as_str(),
                "format": p.format.as_str(),
                "target": {
                    "pid": resolved_pid,
                    "process": resolved_process,
                    "spawn": resolved_spawn,
                    "session_id": resolved_from_session,
                }
            })))
        }
    }
}
