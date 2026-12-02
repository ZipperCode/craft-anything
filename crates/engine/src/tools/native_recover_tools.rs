//! Bounded symbolic recovery & dual-execution/SMT verification (`native_recover`).
//!
//! Actions: `status` | `explore` | `handlers` | `merge` | `verify`.
//!
//! Hard epistemic & boundary invariants:
//! - Explicit `BoundedSnapshot` (`arch`, `entry`, `stop_addresses`, `registers`, `segments`,
//!   `symbolic_inputs`, `output`) and bounded budgets (`branch_budget`, `max_instructions`,
//!   `max_depth`, `timeout_ms`).
//! - Strictly FORBIDS fabricated/default zero symbolic seeds: every symbolic input MUST provide an
//!   explicit `seed` (and satisfy `[min, max]` when supplied).
//! - Rejects empty/malformed merge predicates or outputs rather than silently falling back to `true`/0.
//! - Verification strictly separates:
//!   - `finite_vectors`: concrete differential testing (`dynamic_call_observation` only; NEVER claims
//!     universal mathematical equivalence);
//!   - `smt_formal`: Z3 SMT equivalence over the *modeled* domain only (distinguishes `full_algorithm`
//!     vs `return_only` vs `inconclusive`/`unverified`);
//!   - raw `llvm_ir` candidate: dual-execution machine code (Triton vs llvmlite MCJIT) over finite
//!     vectors only (no unlifted SMT claim).
//! - Deep-mode only (excluded from `clean_room.rs`) with honest side-effect flags.

use super::triton_trace_tools::{TritonArch, TritonOutputSpec};
use super::vmp_tools::parse_u64_address;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::native_workers::{
    DEFAULT_ARTIFACT_SPILL_BYTES, DEFAULT_NATIVE_WORKER_STDOUT_CAP, NATIVE_RECOVER_VERIFY_PY, NATIVE_RECOVER_WORKER_PY, NativePythonWorkerRequest,
    NativeWorkerOutcome, run_native_python_worker, spill_large_text_artifact,
};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::runtime_env::load_managed_env;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

pub const DEFAULT_BRANCH_BUDGET: usize = 20;
pub const MAX_BRANCH_BUDGET: usize = 1_000;
pub const DEFAULT_RECOVER_MAX_INSTRUCTIONS: usize = 5_000;
pub const MAX_RECOVER_INSTRUCTIONS: usize = 200_000;
pub const DEFAULT_MAX_DEPTH: usize = 50;
pub const MAX_DEPTH_CAP: usize = 500;
pub const DEFAULT_RECOVER_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_HANDLER_MAX_INSTRUCTIONS: usize = 2_000;

pub const FINITE_VECTOR_NOTICE: &str = "Finite-vector differential verification provides observation-level evidence (`dynamic_call_observation`) on tested inputs only; it NEVER proves universal mathematical equivalence.";
pub const SMT_FORMAL_NOTICE: &str = "Formal SMT equivalence proves equivalence strictly within the modeled input domain and modeled side effects; unmodeled memory side effects or uncovered domain regions prevent full-algorithm equivalence.";
pub const RAW_LLVM_FINITE_ONLY_NOTICE: &str = "Formal SMT equivalence is not supported for raw LLVM IR candidates without symbolic lifting; only finite-vector dual machine-code execution (Triton vs MCJIT) applies.";

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "native_recover",
        title: "Bounded symbolic recovery, handler slicing, path merge & dual verification",
        summary: "Bounded native algorithm recovery (`status` / `explore` / `handlers` / `merge` / `verify`) using embedded Triton + Z3 + llvmlite workers. Enforces explicit `BoundedSnapshot`, bounded budgets (`branch_budget`/`max_instructions`/`max_depth`/`timeout_ms`), explicit symbolic seeds (no fabricated defaults), and strict epistemic separation between `finite_vectors`, `smt_formal`, and dual machine-code comparison.",
        beginner: "Explore bounded symbolic paths, slice VM handlers, merge guarded paths, or differentially verify recovered expressions.",
        toolset: Toolset::Native,
        effects: Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE,
        requires: Requires::Nothing,
        input_schema: schema_of::<NativeRecoverParams>,
        run: native_recover,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoverAction {
    Status,
    Explore,
    Handlers,
    Merge,
    Verify,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SymbolicInputKind {
    #[default]
    Register,
    Memory,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolicInputSpec {
    #[serde(default)]
    pub kind: SymbolicInputKind,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub address: Option<Value>,
    #[serde(default = "d_input_size")]
    pub size: usize,
    #[serde(default)]
    pub alias: Option<String>,
    /// Mandatory concrete seed value (fabricating default/zero seeds is strictly forbidden).
    pub seed: Option<Value>,
    #[serde(default)]
    pub min: Option<Value>,
    #[serde(default)]
    pub max: Option<Value>,
}

fn d_input_size() -> usize {
    4
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSegment {
    pub address: Value,
    /// Hex-encoded bytes mapped at `address`.
    pub bytes: String,
    #[serde(default)]
    pub permissions: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoundedSnapshot {
    pub arch: TritonArch,
    pub entry: Value,
    #[serde(default)]
    pub stop_addresses: Vec<Value>,
    #[serde(default)]
    pub registers: BTreeMap<String, Value>,
    #[serde(default)]
    pub segments: Vec<SnapshotSegment>,
    #[serde(default)]
    pub symbolic_inputs: Vec<SymbolicInputSpec>,
    pub output: TritonOutputSpec,
    #[serde(default)]
    pub thumb: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoverBounds {
    #[serde(default = "d_branch_budget")]
    pub branch_budget: usize,
    #[serde(default = "d_recover_max_insns")]
    pub max_instructions: usize,
    #[serde(default = "d_max_depth")]
    pub max_depth: usize,
    #[serde(default = "d_recover_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for RecoverBounds {
    fn default() -> Self {
        Self {
            branch_budget: DEFAULT_BRANCH_BUDGET,
            max_instructions: DEFAULT_RECOVER_MAX_INSTRUCTIONS,
            max_depth: DEFAULT_MAX_DEPTH,
            timeout_ms: DEFAULT_RECOVER_TIMEOUT_MS,
        }
    }
}

fn d_branch_budget() -> usize {
    DEFAULT_BRANCH_BUDGET
}
fn d_recover_max_insns() -> usize {
    DEFAULT_RECOVER_MAX_INSTRUCTIONS
}
fn d_max_depth() -> usize {
    DEFAULT_MAX_DEPTH
}
fn d_recover_timeout_ms() -> u64 {
    DEFAULT_RECOVER_TIMEOUT_MS
}
fn d_true() -> bool {
    true
}
fn d_output_bits() -> u32 {
    32
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandlerRange {
    pub start: Value,
    pub stop: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MergePathSpec {
    #[serde(default)]
    pub path_id: Option<Value>,
    pub predicate: String,
    pub output_ast: String,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MergeInputDecl {
    pub name: String,
    pub size_bits: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProofMode {
    FiniteVectors,
    SmtFormal,
    #[default]
    Both,
}

impl ProofMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            ProofMode::FiniteVectors => "finite_vectors",
            ProofMode::SmtFormal => "smt_formal",
            ProofMode::Both => "both",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveredCandidateKind {
    Smt2,
    Ast,
    LlvmIr,
}

impl RecoveredCandidateKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            RecoveredCandidateKind::Smt2 => "smt2",
            RecoveredCandidateKind::Ast => "ast",
            RecoveredCandidateKind::LlvmIr => "llvm_ir",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoveredCandidateInput {
    pub name: String,
    pub size_bits: u32,
    #[serde(default)]
    pub reg: Option<String>,
    #[serde(default)]
    pub kind: SymbolicInputKind,
    #[serde(default)]
    pub address: Option<Value>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub min: Option<Value>,
    #[serde(default)]
    pub max: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemorySideEffectSpec {
    pub address: Value,
    pub size: usize,
    #[serde(default)]
    pub condition: Option<String>,
    pub value: Value,
    #[serde(default)]
    pub else_value: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoveredCandidate {
    pub kind: RecoveredCandidateKind,
    #[serde(default)]
    pub expression: Option<String>,
    #[serde(default)]
    pub llvm_ir: Option<String>,
    #[serde(default)]
    pub inputs: Vec<RecoveredCandidateInput>,
    pub output: TritonOutputSpec,
    #[serde(default)]
    pub domain_predicate: Option<String>,
    #[serde(default)]
    pub domain_guard: Option<String>,
    #[serde(default)]
    pub memory_side_effects: Vec<MemorySideEffectSpec>,
    #[serde(default)]
    pub strict_memory_check: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyTestGeneration {
    #[serde(default = "d_true")]
    pub boundary: bool,
    #[serde(default)]
    pub random_count: Option<usize>,
    #[serde(default)]
    pub seed: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeRecoverParams {
    pub action: RecoverAction,
    #[serde(default)]
    pub snapshot: Option<BoundedSnapshot>,
    #[serde(default)]
    pub bounds: RecoverBounds,
    /// `handlers`: target handler range `{ start, stop }`.
    #[serde(default)]
    pub range: Option<HandlerRange>,
    /// `handlers`: explicit symbolic inputs (seeds required).
    #[serde(default)]
    pub inputs: Vec<SymbolicInputSpec>,
    /// `handlers`: explicit output spec.
    #[serde(default)]
    pub output: Option<TritonOutputSpec>,
    /// `handlers`: synthesize expression (default true).
    #[serde(default = "d_true")]
    pub synthesize: bool,
    /// `merge`: path predicates & output ASTs.
    #[serde(default)]
    pub paths: Vec<MergePathSpec>,
    /// `merge`: declared symbolic input widths.
    #[serde(default)]
    pub merge_inputs: Vec<MergeInputDecl>,
    /// `merge`: output bit-width (default 32).
    #[serde(default = "d_output_bits")]
    pub output_size_bits: u32,
    /// `merge` / `handlers`: optional architecture override.
    #[serde(default)]
    pub arch: Option<TritonArch>,
    /// `verify`: candidate artifact (`smt2`, `ast`, or `llvm_ir`).
    #[serde(default)]
    pub recovered: Option<RecoveredCandidate>,
    /// `verify`: explicit concrete test vectors (`[{"x": "0x1", ...}]`).
    #[serde(default)]
    pub vectors: Vec<BTreeMap<String, Value>>,
    /// `verify`: deterministic test vector generator options.
    #[serde(default)]
    pub test_generation: Option<VerifyTestGeneration>,
    /// `verify`: verification mode (`finite_vectors`, `smt_formal`, or `both`).
    #[serde(default)]
    pub proof_mode: ProofMode,
}

/// Strictly classify the epistemic assurance outcome of `native_recover` verification.
///
/// Never upgrades `finite_vectors` agreement or unmodeled-effect proofs to universal equivalence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationConclusion {
    pub proof_mode: ProofMode,
    pub candidate_kind: RecoveredCandidateKind,
    pub assurance_level: String,
    pub proof_label: String,
    pub smt_formal_proved: bool,
    pub formal_proof_scope: Option<String>,
    pub side_effects_proved: bool,
    pub universal_equivalence_claimed: bool,
    pub limitation_notice: String,
}

#[derive(Debug, Clone, Copy)]
pub struct VerificationInput {
    pub proof_mode: ProofMode,
    pub candidate_kind: RecoveredCandidateKind,
    pub finite_all_passed: bool,
    pub finite_total: usize,
    pub smt_proved: bool,
    pub side_effects_proved: bool,
    pub observed_memory_writes: bool,
    pub domain_total: bool,
}

pub fn classify_verification_conclusion(input: VerificationInput) -> VerificationConclusion {
    let VerificationInput {
        proof_mode,
        candidate_kind,
        finite_all_passed,
        finite_total,
        smt_proved,
        side_effects_proved,
        observed_memory_writes,
        domain_total,
    } = input;
    if candidate_kind == RecoveredCandidateKind::LlvmIr {
        let ok = finite_all_passed && finite_total > 0;
        return VerificationConclusion {
            proof_mode,
            candidate_kind,
            assurance_level: if ok { "dynamic_call_observation".into() } else { "unverified".into() },
            proof_label: if ok { "dual_machine_code_finite_vectors_only".into() } else { "dual_machine_code_mismatch_or_incomplete".into() },
            smt_formal_proved: false,
            formal_proof_scope: None,
            side_effects_proved: false,
            universal_equivalence_claimed: false,
            limitation_notice: RAW_LLVM_FINITE_ONLY_NOTICE.into(),
        };
    }

    match proof_mode {
        ProofMode::FiniteVectors => {
            let ok = finite_all_passed && finite_total > 0;
            VerificationConclusion {
                proof_mode,
                candidate_kind,
                assurance_level: if ok { "dynamic_call_observation".into() } else { "unverified".into() },
                proof_label: if ok { "finite_vectors_observation_only".into() } else { "finite_vectors_failed".into() },
                smt_formal_proved: false,
                formal_proof_scope: None,
                side_effects_proved: false,
                universal_equivalence_claimed: false,
                limitation_notice: FINITE_VECTOR_NOTICE.into(),
            }
        }
        ProofMode::SmtFormal | ProofMode::Both => {
            if proof_mode == ProofMode::Both && (!finite_all_passed || finite_total == 0) {
                return VerificationConclusion {
                    proof_mode,
                    candidate_kind,
                    assurance_level: "unverified".into(),
                    proof_label: "counterexample_or_finite_failure".into(),
                    smt_formal_proved: false,
                    formal_proof_scope: None,
                    side_effects_proved: false,
                    universal_equivalence_claimed: false,
                    limitation_notice: SMT_FORMAL_NOTICE.into(),
                };
            }
            if smt_proved && domain_total && (side_effects_proved || !observed_memory_writes) {
                VerificationConclusion {
                    proof_mode,
                    candidate_kind,
                    assurance_level: "algorithm_recovery".into(),
                    proof_label: "smt_formal_modeled_domain_full_algorithm".into(),
                    smt_formal_proved: true,
                    formal_proof_scope: Some("full_algorithm".into()),
                    side_effects_proved: side_effects_proved || !observed_memory_writes,
                    // Never claims universal equivalence outside the modeled domain/ABI!
                    universal_equivalence_claimed: false,
                    limitation_notice: SMT_FORMAL_NOTICE.into(),
                }
            } else if smt_proved {
                VerificationConclusion {
                    proof_mode,
                    candidate_kind,
                    assurance_level: "dynamic_call_observation".into(),
                    proof_label: "smt_formal_return_only_or_partial_domain".into(),
                    smt_formal_proved: true,
                    formal_proof_scope: Some("return_only".into()),
                    side_effects_proved,
                    universal_equivalence_claimed: false,
                    limitation_notice: SMT_FORMAL_NOTICE.into(),
                }
            } else if proof_mode == ProofMode::Both && finite_all_passed && finite_total > 0 {
                VerificationConclusion {
                    proof_mode,
                    candidate_kind,
                    assurance_level: "dynamic_call_observation".into(),
                    proof_label: "smt_inconclusive_finite_vectors_only".into(),
                    smt_formal_proved: false,
                    formal_proof_scope: None,
                    side_effects_proved: false,
                    universal_equivalence_claimed: false,
                    limitation_notice: format!("{SMT_FORMAL_NOTICE} {FINITE_VECTOR_NOTICE}"),
                }
            } else {
                VerificationConclusion {
                    proof_mode,
                    candidate_kind,
                    assurance_level: "unverified".into(),
                    proof_label: "smt_unproved_or_disproved".into(),
                    smt_formal_proved: false,
                    formal_proof_scope: None,
                    side_effects_proved: false,
                    universal_equivalence_claimed: false,
                    limitation_notice: SMT_FORMAL_NOTICE.into(),
                }
            }
        }
    }
}

fn validate_bounds(b: &RecoverBounds) -> Result<(), ToolError> {
    if b.branch_budget == 0 || b.branch_budget > MAX_BRANCH_BUDGET {
        return Err(ToolError::invalid(format!("`bounds.branch_budget` must be in 1..={MAX_BRANCH_BUDGET} (got {})", b.branch_budget)));
    }
    if b.max_instructions == 0 || b.max_instructions > MAX_RECOVER_INSTRUCTIONS {
        return Err(ToolError::invalid(format!("`bounds.max_instructions` must be in 1..={MAX_RECOVER_INSTRUCTIONS} (got {})", b.max_instructions)));
    }
    if b.max_depth == 0 || b.max_depth > MAX_DEPTH_CAP {
        return Err(ToolError::invalid(format!("`bounds.max_depth` must be in 1..={MAX_DEPTH_CAP} (got {})", b.max_depth)));
    }
    if b.timeout_ms < 1_000 {
        return Err(ToolError::invalid("`bounds.timeout_ms` must be >= 1000 ms."));
    }
    Ok(())
}

fn validate_symbolic_inputs(inputs: &[SymbolicInputSpec], context_label: &str) -> Result<(), ToolError> {
    if inputs.is_empty() {
        return Err(ToolError::invalid(format!(
            "{context_label} requires at least one explicit symbolic input with a concrete `seed` (fabricating default/zero seeds is forbidden)."
        )));
    }
    for (i, inp) in inputs.iter().enumerate() {
        // Strictly reject missing/null seeds — NEVER fabricate 0 or default seeds.
        let seed_val = inp.seed.as_ref().ok_or_else(|| {
            ToolError::invalid(format!(
                "{context_label}[{i}] is missing mandatory concrete `seed`; fabricating default or zero symbolic seeds is strictly forbidden."
            ))
        })?;
        let seed_u64 = parse_u64_address(seed_val, &format!("{context_label}[{i}].seed"))?;
        if let Some(min_v) = &inp.min {
            let min_u64 = parse_u64_address(min_v, &format!("{context_label}[{i}].min"))?;
            if seed_u64 < min_u64 {
                return Err(ToolError::invalid(format!("{context_label}[{i}].seed (0x{seed_u64:x}) is below declared min (0x{min_u64:x})")));
            }
        }
        if let Some(max_v) = &inp.max {
            let max_u64 = parse_u64_address(max_v, &format!("{context_label}[{i}].max"))?;
            if seed_u64 > max_u64 {
                return Err(ToolError::invalid(format!("{context_label}[{i}].seed (0x{seed_u64:x}) exceeds declared max (0x{max_u64:x})")));
            }
        }
        match inp.kind {
            SymbolicInputKind::Register => {
                if inp.name.as_deref().map(str::trim).is_none_or(str::is_empty) {
                    return Err(ToolError::invalid(format!("{context_label}[{i}] (register) requires non-empty `name`.")));
                }
            }
            SymbolicInputKind::Memory => {
                let addr = inp.address.as_ref().ok_or_else(|| ToolError::invalid(format!("{context_label}[{i}] (memory) requires explicit `address`.")))?;
                let _ = parse_u64_address(addr, &format!("{context_label}[{i}].address"))?;
                if inp.size == 0 || inp.size > 64 {
                    return Err(ToolError::invalid(format!("{context_label}[{i}].size must be in 1..=64")));
                }
            }
        }
    }
    Ok(())
}

fn validate_snapshot(snap: &BoundedSnapshot, require_stops: bool, require_symbolic_inputs: bool) -> Result<(), ToolError> {
    let _ = parse_u64_address(&snap.entry, "snapshot.entry")?;
    if require_stops && snap.stop_addresses.is_empty() {
        return Err(ToolError::invalid("`snapshot.stop_addresses` must be non-empty."));
    }
    for (i, s) in snap.stop_addresses.iter().enumerate() {
        let _ = parse_u64_address(s, &format!("snapshot.stop_addresses[{i}]"))?;
    }
    if snap.segments.is_empty() {
        return Err(ToolError::invalid("`snapshot.segments` must contain at least one mapped code/memory segment."));
    }
    for (i, seg) in snap.segments.iter().enumerate() {
        let _ = parse_u64_address(&seg.address, &format!("snapshot.segments[{i}].address"))?;
        let hex_clean: String = seg.bytes.chars().filter(|c| !c.is_whitespace()).collect();
        if hex_clean.is_empty() || !hex_clean.len().is_multiple_of(2) || !hex_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ToolError::invalid(format!("`snapshot.segments[{i}].bytes` must be non-empty even-length hex bytes.")));
        }
    }
    for (reg, val) in &snap.registers {
        if reg.trim().is_empty() {
            return Err(ToolError::invalid("`snapshot.registers` contains an empty register name."));
        }
        let _ = parse_u64_address(val, &format!("snapshot.registers.{reg}"))?;
    }
    if require_symbolic_inputs {
        validate_symbolic_inputs(&snap.symbolic_inputs, "snapshot.symbolic_inputs")?;
    }
    match &snap.output {
        TritonOutputSpec::Register { target } if target.trim().is_empty() => {
            return Err(ToolError::invalid("`snapshot.output.target` must be non-empty."));
        }
        TritonOutputSpec::Memory { address, size } => {
            let _ = parse_u64_address(address, "snapshot.output.address")?;
            if *size == 0 || *size > 64 {
                return Err(ToolError::invalid("`snapshot.output.size` must be in 1..=64."));
            }
        }
        _ => {}
    }
    Ok(())
}

fn artifact_root_for(ctx: &Ctx<'_>, subdir: &str) -> PathBuf {
    if let Some(proj) = &ctx.session.project { proj.root.join("artifacts").join(subdir) } else { ctx.session.config_dir().join("artifacts").join(subdir) }
}

fn native_recover(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NativeRecoverParams = parse_params(params)?;
    let store_dir = ctx.session.settings.engine_store_dir();
    let managed_env = load_managed_env(&ctx.session.config_dir().join(".env")).unwrap_or_default();
    let extra_env = BTreeMap::new();
    let explicit_py = std::env::var_os("TRITON_PYTHON").map(PathBuf::from);

    let run_worker = |entry_file: &str, payload: &Value, timeout_ms: u64| -> Result<NativeWorkerOutcome, ToolError> {
        run_native_python_worker(&NativePythonWorkerRequest {
            store_dir: &store_dir,
            managed_env: &managed_env,
            workspace_dir: ctx.session.project.as_ref().map(|pr| pr.root.as_path()),
            explicit_python: explicit_py.as_deref(),
            only_configured_python: ctx.session.settings.engines.only_configured,
            bundle_name: "native-recover",
            entry_file,
            files: &[("native-recover-worker.py", NATIVE_RECOVER_WORKER_PY), ("native-recover-verify.py", NATIVE_RECOVER_VERIFY_PY)],
            args: &[],
            stdin_payload: Some(payload),
            extra_env: &extra_env,
            cwd: None,
            timeout: Duration::from_millis(timeout_ms),
            stdout_cap: DEFAULT_NATIVE_WORKER_STDOUT_CAP,
            cancel: Some({
                let c = ctx.cancel.clone();
                std::sync::Arc::new(move || c.is_cancelled())
            }),
        })
    };

    match p.action {
        RecoverAction::Status => {
            let outcome = run_worker("native-recover-worker.py", &json!({"action": "status"}), 20_000)?;
            let body = match outcome {
                NativeWorkerOutcome::Ok { response, .. } => json!({"action": "status", "worker": response}),
                NativeWorkerOutcome::MissingDependency(info) => json!({"action": "status", "installed": false, "missing_dependency": info}),
                NativeWorkerOutcome::Failed { message, stderr, exit_code } => {
                    json!({"action": "status", "installed": false, "error": message, "stderr": stderr, "exit_code": exit_code})
                }
            };
            let ev = EvidenceBuilder::new(
                "native_recover",
                Subject { kind: "native".into(), sha256: None, name: Some(("native_recover").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary("Native recovery engine status checked")
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
        RecoverAction::Explore => {
            validate_bounds(&p.bounds)?;
            let snap =
                p.snapshot.as_ref().ok_or_else(|| ToolError::invalid("`native_recover` action `explore` requires explicit `snapshot` (BoundedSnapshot)."))?;
            validate_snapshot(snap, true, true)?;
            let payload = json!({
                "action": "explore",
                "snapshot": snap,
                "bounds": p.bounds,
            });
            let outcome = run_worker("native-recover-worker.py", &payload, p.bounds.timeout_ms)?;
            handle_recover_worker_outcome(ctx, "explore", outcome, None)
        }
        RecoverAction::Handlers => {
            let max_insns = p.bounds.max_instructions.min(MAX_RECOVER_INSTRUCTIONS);
            if max_insns == 0 {
                return Err(ToolError::invalid("`bounds.max_instructions` must be >= 1."));
            }
            let snap = p.snapshot.as_ref().ok_or_else(|| ToolError::invalid("`native_recover` action `handlers` requires explicit `snapshot`."))?;
            validate_snapshot(snap, false, false)?;
            let range = p.range.as_ref().ok_or_else(|| ToolError::invalid("`native_recover` action `handlers` requires `range: { start, stop }`."))?;
            let start = parse_u64_address(&range.start, "range.start")?;
            let stop = parse_u64_address(&range.stop, "range.stop")?;
            if start == stop {
                return Err(ToolError::invalid("`range.start` and `range.stop` must be distinct addresses."));
            }
            validate_symbolic_inputs(&p.inputs, "inputs")?;
            let out_spec = p.output.as_ref().ok_or_else(|| ToolError::invalid("`native_recover` action `handlers` requires explicit `output`."))?;
            let payload = json!({
                "action": "handlers",
                "snapshot": snap,
                "arch": p.arch.unwrap_or(snap.arch).as_str(),
                "range": range,
                "inputs": p.inputs,
                "output": out_spec,
                "bounds": { "max_instructions": p.bounds.max_instructions.min(DEFAULT_HANDLER_MAX_INSTRUCTIONS.max(p.bounds.max_instructions)) },
                "synthesize": p.synthesize,
            });
            let outcome = run_worker("native-recover-worker.py", &payload, p.bounds.timeout_ms)?;
            handle_recover_worker_outcome(ctx, "handlers", outcome, None)
        }
        RecoverAction::Merge => {
            if p.paths.is_empty() {
                return Err(ToolError::invalid("`native_recover` action `merge` requires non-empty `paths`."));
            }
            if p.merge_inputs.is_empty() {
                return Err(ToolError::invalid("`native_recover` action `merge` requires non-empty `merge_inputs` declaring symbolic variable bit-widths."));
            }
            for (i, path) in p.paths.iter().enumerate() {
                if path.predicate.trim().is_empty() || path.output_ast.trim().is_empty() {
                    return Err(ToolError::invalid(format!(
                        "paths[{i}] has blank `predicate` or `output_ast`; refusing to fabricate fallback `true`/0 formulas."
                    )));
                }
            }
            for (i, mi) in p.merge_inputs.iter().enumerate() {
                if mi.name.trim().is_empty() || mi.size_bits == 0 || mi.size_bits > 256 {
                    return Err(ToolError::invalid(format!("merge_inputs[{i}] must have non-empty name and size_bits in 1..=256.")));
                }
            }
            let payload = json!({
                "action": "merge",
                "paths": p.paths,
                "inputs": p.merge_inputs,
                "output_size_bits": p.output_size_bits,
                "arch": p.arch.unwrap_or_default().as_str(),
            });
            let outcome = run_worker("native-recover-worker.py", &payload, p.bounds.timeout_ms)?;
            handle_recover_worker_outcome(ctx, "merge", outcome, None)
        }
        RecoverAction::Verify => {
            validate_bounds(&p.bounds)?;
            let snap = p.snapshot.as_ref().ok_or_else(|| ToolError::invalid("`native_recover` action `verify` requires explicit `snapshot`."))?;
            validate_snapshot(snap, true, true)?;
            let cand = p.recovered.as_ref().ok_or_else(|| ToolError::invalid("`native_recover` action `verify` requires `recovered` candidate."))?;

            // Validate candidate content for its declared kind.
            match cand.kind {
                RecoveredCandidateKind::LlvmIr => {
                    if cand.llvm_ir.as_deref().map(str::trim).is_none_or(str::is_empty) {
                        return Err(ToolError::invalid("`recovered.kind == \"llvm_ir\"` requires non-empty `recovered.llvm_ir`."));
                    }
                    if p.proof_mode == ProofMode::SmtFormal {
                        return Err(ToolError::invalid(RAW_LLVM_FINITE_ONLY_NOTICE).with_remediation(
                            "Use `proof_mode: \"finite_vectors\"` for dual machine-code execution, or supply a lifted `smt2`/`ast` candidate for `smt_formal`.",
                        ));
                    }
                }
                RecoveredCandidateKind::Smt2 | RecoveredCandidateKind::Ast => {
                    if cand.expression.as_deref().map(str::trim).is_none_or(str::is_empty) {
                        return Err(ToolError::invalid(format!("`recovered.kind == \"{}\"` requires non-empty `recovered.expression`.", cand.kind.as_str())));
                    }
                }
            }

            // Ensure supplied user vectors include every declared candidate input (no defaulting missing inputs to 0).
            for (vi, vec_map) in p.vectors.iter().enumerate() {
                for decl in &cand.inputs {
                    if !vec_map.contains_key(&decl.name) {
                        return Err(ToolError::invalid(format!(
                            "vectors[{vi}] is missing required declared input '{}'; missing inputs are never defaulted to 0.",
                            decl.name
                        )));
                    }
                }
            }

            let payload = json!({
                "action": "verify",
                "snapshot": snap,
                "recovered": cand,
                "vectors": p.vectors,
                "test_generation": p.test_generation,
                "proof_mode": p.proof_mode.as_str(),
                "bounds": p.bounds,
            });
            let outcome = run_worker("native-recover-verify.py", &payload, p.bounds.timeout_ms)?;
            handle_recover_worker_outcome(ctx, "verify", outcome, Some((p.proof_mode, cand.kind)))
        }
    }
}

fn handle_recover_worker_outcome(
    ctx: &mut Ctx<'_>,
    action: &str,
    outcome: NativeWorkerOutcome,
    verify_ctx: Option<(ProofMode, RecoveredCandidateKind)>,
) -> Result<ToolOutput, ToolError> {
    match outcome {
        NativeWorkerOutcome::MissingDependency(info) => {
            let details = info.to_json();
            Err(ToolError::new(ErrorCode::EngineMissing, info.message).with_remediation(info.setup_hint).with_details(details))
        }
        NativeWorkerOutcome::Failed { message, stderr, exit_code } => {
            Err(ToolError::new(ErrorCode::ProgramFailed, message).with_details(json!({"action": action, "stderr": stderr, "exit_code": exit_code})))
        }
        NativeWorkerOutcome::Ok { response, duration_ms, .. } => {
            if response.get("status").and_then(Value::as_str) == Some("error") {
                let msg = response.get("error").and_then(Value::as_str).unwrap_or("native_recover worker error");
                return Err(ToolError::new(ErrorCode::ProgramFailed, msg).with_details(response));
            }
            let art_dir = artifact_root_for(ctx, "native_recover");
            let mut spilled = BTreeMap::new();
            for (ptr, fname) in
                [("/result/merged_smt2", "merged.smt2"), ("/result/llvm/ir", "merged.ll"), ("/result/transition_formula", "handler_transition.smt2")]
            {
                if let Some(txt) = response.pointer(ptr).and_then(Value::as_str)
                    && !txt.is_empty()
                {
                    let s = spill_large_text_artifact(&art_dir, &format!("{}_{fname}", &sha256_hex(txt.as_bytes())[..12]), txt, DEFAULT_ARTIFACT_SPILL_BYTES)?;
                    spilled.insert(fname.to_string(), json!(s));
                }
            }

            let conclusion = verify_ctx.map(|(mode, kind)| {
                let res = response.get("result").unwrap_or(&response);
                let passed = res.get("passed_count").and_then(Value::as_u64).unwrap_or(0) as usize;
                let total = res.get("total_count").and_then(Value::as_u64).unwrap_or(0) as usize;
                let smt_proved = res.get("smt_formal_proved").and_then(Value::as_bool).unwrap_or(false);
                let side_effects_proved = res.get("side_effects_proved").and_then(Value::as_bool).unwrap_or(false);
                let observed_writes = res.get("observed_memory_writes").and_then(Value::as_bool).unwrap_or(false);
                let domain_total = res.get("uncovered_domain_sample").map(Value::is_null).unwrap_or(true);
                classify_verification_conclusion(VerificationInput {
                    proof_mode: mode,
                    candidate_kind: kind,
                    finite_all_passed: passed == total,
                    finite_total: total,
                    smt_proved,
                    side_effects_proved,
                    observed_memory_writes: observed_writes,
                    domain_total,
                })
            });

            let body = json!({
                "action": action,
                "duration_ms": duration_ms,
                "result": response.get("result").cloned().unwrap_or(response),
                "artifacts": spilled,
                "verification_conclusion": conclusion,
            });
            let ev = EvidenceBuilder::new(
                "native_recover",
                Subject { kind: "native".into(), sha256: None, name: Some(("native_recover").into()) },
                Environment::builtin(ctx.session.clean_room()),
            )
            .summary(format!("native_recover `{action}` completed in {duration_ms}ms"))
            .result(body)
            .authority(Authority::OutsideService)
            .confidence(Confidence::Derived)
            .coverage(Coverage { status: CoverageStatus::Partial, examined: None, total: None, next_offset: None })
            .limitation(Limitation::new("scope", SMT_FORMAL_NOTICE))
            .build()?;
            Ok(ToolOutput::evidence(ev))
        }
    }
}
