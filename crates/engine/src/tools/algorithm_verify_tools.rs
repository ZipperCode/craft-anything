//! Algorithm differential verification tool (`algorithm_verify`).
//!
//! Combines pure Rust finite-vector differential comparison (L2 `protocol_diff`) with an optional
//! external executable sampler (L3 `protocol_workers::run_algorithm_executable`).
//!
//! Epistemic & safety disciplines:
//! - Supports `boundary`, `random`, and `captured_payload` input vector categories.
//! - Explicitly records `verification_mode` (`finite_vectors` / `differential_replay`), per-category
//!   coverage, per-vector exit code / stdout / stderr / side-effect match status, and exact first
//!   differing byte offset on mismatch.
//! - ALWAYS marks `proves_whole_domain_equivalence: false` and attaches an explicit Limitation:
//!   results hold ONLY on the tested finite input domain, never claiming whole-domain mathematical
//!   equivalence.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::protocol_diff::{
    ALGORITHM_FINITE_DOMAIN_NOTICE, AlgorithmSampleObservation, AlgorithmVectorCategory, AlgorithmVectorPair, AlgorithmVerificationMode,
    verify_algorithm_vectors,
};
use craft_anything_engines::protocol_workers::{AlgorithmExecSpec, run_algorithm_executable};
use craft_anything_evidence::{AssuranceLevel, Authority, Confidence, Coverage, Environment, EvidenceBuilder, Limitation, Subject, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

const DEFAULT_TIMEOUT_SECS: u64 = 15;
const MAX_TIMEOUT_SECS: u64 = 120;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const HARD_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_VECTORS: usize = 256;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "algorithm_verify",
        title: "Finite-vector differential algorithm verification",
        summary: "Compare oracle vs candidate algorithm outputs and side effects offline (`compare_vectors`) or by executing oracle/candidate commands (`run_differential`) across `boundary`, `random`, and `captured_payload` vectors. Records match coverage, exact mismatch byte offsets, verification mode (`finite_vectors` / `differential_replay`), and strictly bounds conclusions to the tested finite input domain (never claims whole-domain equivalence).",
        beginner: "Verify a reconstructed algorithm against a reference oracle on boundary, random, and captured test vectors.",
        toolset: Toolset::Application,
        effects: Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::EXECUTES_FOREIGN_CODE | Effects::CARRIES_TARGET_CONTENT,
        requires: Requires::Nothing,
        input_schema: schema_of::<AlgorithmVerifyParams>,
        run: algorithm_verify,
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlgorithmVerifyAction {
    CompareVectors,
    RunDifferential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VectorCategorySchema {
    Boundary,
    Random,
    CapturedPayload,
}

impl From<VectorCategorySchema> for AlgorithmVectorCategory {
    fn from(v: VectorCategorySchema) -> Self {
        match v {
            VectorCategorySchema::Boundary => AlgorithmVectorCategory::Boundary,
            VectorCategorySchema::Random => AlgorithmVectorCategory::Random,
            VectorCategorySchema::CapturedPayload => AlgorithmVectorCategory::CapturedPayload,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObservationInput {
    #[serde(default)]
    pub exit_code: i32,
    /// Raw stdout encoded as lowercase/uppercase hex (mutually exclusive with `stdout_utf8`).
    #[serde(default)]
    pub stdout_hex: Option<String>,
    /// UTF-8 stdout convenience string (converted to hex internally).
    #[serde(default)]
    pub stdout_utf8: Option<String>,
    #[serde(default)]
    pub stderr_text: String,
    #[serde(default)]
    pub side_effects: BTreeMap<String, String>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OfflineVectorInput {
    pub id: String,
    pub category: VectorCategorySchema,
    #[serde(default)]
    pub input_preview: String,
    pub oracle: ObservationInput,
    pub candidate: ObservationInput,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutableSpecInput {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DifferentialVectorInput {
    pub id: String,
    pub category: VectorCategorySchema,
    #[serde(default)]
    pub input_hex: Option<String>,
    #[serde(default)]
    pub input_utf8: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlgorithmVerifyParams {
    pub action: AlgorithmVerifyAction,
    /// Offline oracle/candidate vector observations (`compare_vectors`).
    #[serde(default)]
    pub vectors: Vec<OfflineVectorInput>,
    /// External oracle executable (`run_differential`).
    #[serde(default)]
    pub oracle: Option<ExecutableSpecInput>,
    /// External candidate executable (`run_differential`).
    #[serde(default)]
    pub candidate: Option<ExecutableSpecInput>,
    /// Input vectors fed to both `oracle` and `candidate` (`run_differential`).
    #[serde(default)]
    pub run_vectors: Vec<DifferentialVectorInput>,
    /// Whether stderr differences cause vector mismatch (default false).
    #[serde(default)]
    pub compare_stderr: bool,
    /// Per-execution timeout in seconds (default 15, max 120).
    #[serde(default = "d_timeout")]
    pub timeout: u64,
    /// Output cap per process execution (default 256 KiB, max 4 MiB).
    #[serde(default = "d_max_output_bytes")]
    pub max_output_bytes: usize,
}

fn d_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}
fn d_max_output_bytes() -> usize {
    DEFAULT_MAX_OUTPUT_BYTES
}

fn obs_to_core(o: &ObservationInput, label: &str) -> Result<AlgorithmSampleObservation, ToolError> {
    let stdout_hex = match (&o.stdout_hex, &o.stdout_utf8) {
        (Some(_), Some(_)) => return Err(ToolError::invalid(format!("{label}: specify either stdout_hex or stdout_utf8, not both"))),
        (Some(h), None) => h.clone(),
        (None, Some(s)) => hex::encode(s.as_bytes()),
        (None, None) => String::new(),
    };
    Ok(AlgorithmSampleObservation {
        exit_code: o.exit_code,
        stdout_hex,
        stderr_text: o.stderr_text.clone(),
        side_effects: o.side_effects.clone(),
        timed_out: o.timed_out,
        truncated: o.truncated,
    })
}

fn decode_vector_input(v: &DifferentialVectorInput) -> Result<(Vec<u8>, String), ToolError> {
    match (&v.input_hex, &v.input_utf8) {
        (Some(_), Some(_)) => Err(ToolError::invalid(format!("Vector '{}' must specify either input_hex or input_utf8, not both", v.id))),
        (Some(h), None) => {
            let bytes = hex::decode(h.trim()).map_err(|e| ToolError::invalid(format!("Vector '{}' has invalid input_hex: {e}", v.id)))?;
            let preview = format!("hex:{}", &h[..h.len().min(64)]);
            Ok((bytes, preview))
        }
        (None, Some(s)) => {
            let preview = s.chars().take(64).collect();
            Ok((s.as_bytes().to_vec(), preview))
        }
        (None, None) => Ok((Vec::new(), String::new())),
    }
}

fn algorithm_verify(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AlgorithmVerifyParams = parse_params(params)?;
    let timeout = Duration::from_secs(p.timeout.clamp(1, MAX_TIMEOUT_SECS));
    let max_out = p.max_output_bytes.clamp(1024, HARD_MAX_OUTPUT_BYTES);

    let (mode, pairs) = match p.action {
        AlgorithmVerifyAction::CompareVectors => {
            if p.vectors.is_empty() || p.vectors.len() > MAX_VECTORS {
                return Err(ToolError::invalid(format!("compare_vectors requires 1..={MAX_VECTORS} vectors")));
            }
            let mut out = Vec::with_capacity(p.vectors.len());
            for v in &p.vectors {
                out.push(AlgorithmVectorPair {
                    id: v.id.clone(),
                    category: v.category.into(),
                    input_preview: v.input_preview.clone(),
                    oracle: obs_to_core(&v.oracle, &format!("{}.oracle", v.id))?,
                    candidate: obs_to_core(&v.candidate, &format!("{}.candidate", v.id))?,
                });
            }
            (AlgorithmVerificationMode::FiniteVectors, out)
        }
        AlgorithmVerifyAction::RunDifferential => {
            let oracle = p.oracle.as_ref().ok_or_else(|| ToolError::invalid("run_differential requires `oracle`"))?;
            let candidate = p.candidate.as_ref().ok_or_else(|| ToolError::invalid("run_differential requires `candidate`"))?;
            if p.run_vectors.is_empty() || p.run_vectors.len() > MAX_VECTORS {
                return Err(ToolError::invalid(format!("run_differential requires 1..={MAX_VECTORS} run_vectors")));
            }
            let mut out = Vec::with_capacity(p.run_vectors.len());
            for v in &p.run_vectors {
                let (stdin_bytes, preview) = decode_vector_input(v)?;
                let o_obs = run_algorithm_executable(
                    &AlgorithmExecSpec {
                        program: PathBuf::from(&oracle.program),
                        args: oracle.args.clone(),
                        stdin_bytes: stdin_bytes.clone(),
                        env: oracle.env.clone(),
                        cwd: oracle.cwd.as_ref().map(PathBuf::from),
                        timeout,
                        stdout_cap: max_out,
                        stderr_cap: max_out.min(256 * 1024),
                    },
                    Some({
                        let c = ctx.cancel.clone();
                        std::sync::Arc::new(move || c.is_cancelled())
                    }),
                )?;
                let c_obs = run_algorithm_executable(
                    &AlgorithmExecSpec {
                        program: PathBuf::from(&candidate.program),
                        args: candidate.args.clone(),
                        stdin_bytes,
                        env: candidate.env.clone(),
                        cwd: candidate.cwd.as_ref().map(PathBuf::from),
                        timeout,
                        stdout_cap: max_out,
                        stderr_cap: max_out.min(256 * 1024),
                    },
                    Some({
                        let c = ctx.cancel.clone();
                        std::sync::Arc::new(move || c.is_cancelled())
                    }),
                )?;
                out.push(AlgorithmVectorPair {
                    id: v.id.clone(),
                    category: v.category.into(),
                    input_preview: preview,
                    oracle: AlgorithmSampleObservation {
                        exit_code: o_obs.exit_code,
                        stdout_hex: o_obs.stdout_hex,
                        stderr_text: o_obs.stderr_text,
                        side_effects: BTreeMap::new(),
                        timed_out: o_obs.timed_out,
                        truncated: o_obs.truncated,
                    },
                    candidate: AlgorithmSampleObservation {
                        exit_code: c_obs.exit_code,
                        stdout_hex: c_obs.stdout_hex,
                        stderr_text: c_obs.stderr_text,
                        side_effects: BTreeMap::new(),
                        timed_out: c_obs.timed_out,
                        truncated: c_obs.truncated,
                    },
                });
            }
            (AlgorithmVerificationMode::DifferentialReplay, out)
        }
    };

    let report = verify_algorithm_vectors(mode, &pairs, p.compare_stderr)?;
    let assurance = if report.all_matched { AssuranceLevel::AlgorithmRecovery } else { AssuranceLevel::DynamicCallObservation };

    let ev = EvidenceBuilder::new(
        "algorithm_verify",
        Subject { kind: "algorithm".into(), sha256: None, name: Some(format!("{:?}", p.action)) },
        Environment::builtin(ctx.session.clean_room()),
    )
    .summary(format!(
        "algorithm_verify({:?}): {}/{} vectors matched (finite-domain only)",
        report.verification_mode, report.matched_vectors, report.total_vectors
    ))
    .result(json!({
        "action": p.action,
        "report": report,
    }))
    .authority(if p.action == AlgorithmVerifyAction::RunDifferential { Authority::OurRun } else { Authority::OriginalFiles })
    .confidence(Confidence::Derived)
    .assurance_level(assurance)
    .coverage(Coverage::complete(report.total_vectors as u64))
    .limitation(Limitation::new("finite_input_domain_only", ALGORITHM_FINITE_DOMAIN_NOTICE))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}
